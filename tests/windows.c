#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include "visjail.h"

#define CAP 4096
static int context;
static char error[512];
static char profile[64];
static char work[CAP];

static void require(int ok, const char *description, int line) {
    if (!ok) {
        fprintf(stderr, "FAIL line %d: %s (%s; win32=%lu)\n", line, description, error, GetLastError());
        if (context > 0) visjail_windows_destroy(context);
        exit(1);
    }
}
#define CHECK(x) require((x) != 0, #x, __LINE__)

static void utf8(const wchar_t *source, char out[CAP]) {
    CHECK(WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, source, -1, out, CAP, NULL, NULL) > 0);
}

static void capture(int stream, char out[CAP]) {
    int used = 0, count;
    do {
        CHECK(used < CAP - 1 && visjail_poll(stream, 10000) == 1);
        count = visjail_read(stream, out + used, CAP - 1 - used);
        CHECK(count >= 0);
        used += count;
    } while (count != 0);
    out[used] = '\0';
}

static void spawn(int r[4], const char *const *args) {
    char blob[CAP * 4];
    size_t used = 0;
    for (; *args; args++) {
        size_t length = strlen(*args) + 1;
        CHECK(used + length <= sizeof(blob));
        memcpy(blob + used, *args, length);
        used += length;
    }
    CHECK(visjail_spawn(blob, (int)used, "", 1, work, profile, VISJAIL_CONFINED,
          0, 0, 0, 0, r, error, sizeof(error)) == 0);
    CHECK(visjail_close(r[1]) == 0);
}

static void wait_exit(int id, int expected) {
    ULONGLONG deadline = GetTickCount64() + 10000;
    int status, waited;
    while ((waited = visjail_wait(id, 1, &status)) == 0 && GetTickCount64() < deadline) Sleep(10);
    CHECK(waited == 1 && status == expected);
}

static void probe(const char *const *args) {
    int r[4];
    char out[CAP], err[CAP];
    spawn(r, args);
    capture(r[2], out);
    capture(r[3], err);
    if (*err) fputs(err, stderr);
    CHECK(strstr(out, "PASS") != NULL && !strstr(err, "FAIL"));
    wait_exit(r[0], 0);
    CHECK(visjail_close(r[2]) == 0 && visjail_close(r[3]) == 0);
}

static void tree(const char *guest) {
    int r[4], used = 0;
    char out[256] = {0};
    DWORD pid;
    const char *args[] = {guest, "tree", NULL};
    spawn(r, args);
    CHECK(visjail_windows_pid(r[0]) != 0);
    while (!strchr(out, '\n')) {
        CHECK(used < (int)sizeof(out) - 1 && visjail_poll(r[2], 10000) == 1);
        int count = visjail_read(r[2], out + used, (int)sizeof(out) - 1 - used);
        CHECK(count > 0);
        used += count;
    }
    CHECK(sscanf_s(out, "CHILD=%lu", &pid) == 1 && pid != 0);
    HANDLE child = OpenProcess(SYNCHRONIZE, FALSE, pid);
    CHECK(child != NULL && WaitForSingleObject(child, 0) == WAIT_TIMEOUT);
    CHECK(visjail_kill(r[0], 9) == 0);
    wait_exit(r[0], 1);
    CHECK(WaitForSingleObject(child, 10000) == WAIT_OBJECT_0);
    CHECK(CloseHandle(child));
    CHECK(visjail_close(r[2]) == 0 && visjail_close(r[3]) == 0);
}

int wmain(int argc, wchar_t **argv) {
    wchar_t path[CAP];
    char directory[CAP], source[CAP], input[CAP], guest[CAP], app[CAP], staged[CAP];
    int refused[4];
    CHECK(argc == 4);
    CHECK(visjail_abi_version() == 1);
    const char *caps = visjail_capabilities();
    CHECK(strstr(caps, "\"platform\":\"windows\"") && strstr(caps, "\"profile\":\"copy-in\"") &&
          strstr(caps, "\"network_off\"") && !strstr(caps, "\"proxy_port\""));
    utf8(argv[1], directory);
    utf8(argv[2], source);
    utf8(argv[3], input);
    CHECK(swprintf_s(path, CAP, L"%ls\\app", argv[1]) > 0);
    utf8(path, app);
    CHECK(swprintf_s(path, CAP, L"%ls\\work", argv[1]) > 0);
    utf8(path, work);
    CHECK(swprintf_s(path, CAP, L"%ls\\app\\guest.exe", argv[1]) > 0);
    utf8(path, guest);
    CHECK(swprintf_s(path, CAP, L"%ls\\app\\data\\input.txt", argv[1]) > 0);
    utf8(path, staged);
    context = visjail_windows_create(directory, error, sizeof(error));
    CHECK(context > 0);
    CHECK(sprintf_s(profile, sizeof(profile), "windows:%d", context) > 0);
    CHECK(visjail_windows_stage(context, source, "guest.exe", error, sizeof(error)) == 0);
    CHECK(visjail_windows_stage(context, input, "data/input.txt", error, sizeof(error)) == 0);
    CHECK(visjail_windows_seal(context, error, sizeof(error)) == 0);
    CHECK(visjail_spawn(guest, (int)strlen(guest) + 1, "", 1, NULL, profile,
        VISJAIL_CONFINED, 0, 0, 1, 0, refused, error, sizeof(error)) < 0);
    error[0] = '\0';
    HANDLE mutation = CreateFileW(path, FILE_WRITE_DATA | DELETE,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(mutation == INVALID_HANDLE_VALUE && GetLastError() == ERROR_SHARING_VIOLATION);

    const char *token[] = {guest, "token", NULL};
    const char *denial[] = {guest, "denied-file", input, NULL};
    const char *metadata[] = {guest, "sealed-metadata", guest, staged, app, NULL};
    probe(token);
    probe(denial);
    probe(metadata);
    tree(guest);
    CHECK(visjail_windows_destroy(context) == 0);
    context = 0;
    puts(caps);
    puts("PASS Windows copy-in, denial, sealed metadata and process-tree cleanup");
    return 0;
}

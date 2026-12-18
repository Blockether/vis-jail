#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <aclapi.h>
#include <shlobj.h>
#include <knownfolders.h>
#include <sddl.h>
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

static int spawn_in(int r[4], const char *const *args, const char *cwd) {
    char blob[CAP * 4];
    size_t used = 0;
    for (; *args; args++) {
        size_t length = strlen(*args) + 1;
        CHECK(used + length <= sizeof(blob));
        memcpy(blob + used, *args, length);
        used += length;
    }
    return visjail_spawn(blob, (int)used, "PATH=C:\\Windows\\System32", 25, cwd, profile, VISJAIL_CONFINED,
        0, 0, 0, 0, r, error, sizeof(error));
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

static int refused_slots[4];
static void wait_exit(int id, int expected);

static int launch_refused(const visjail_launch_op *ops, int op_count, const visjail_fd *fds, int fd_count,
    int flags, char *message, int message_cap) {
    message[0] = '\0';
    return visjail_spawn_v2("", 1, "", 1, NULL, NULL, flags, 0, 0, 0, 0, ops, op_count, fds, fd_count,
                            refused_slots, message, message_cap);
}

static int refused_result(void) {
    return refused_slots[0] == -1 && refused_slots[1] == -1 && refused_slots[2] == -1 && refused_slots[3] == -1;
}

static int spawn_v2(int r[4], const char *const *args, const visjail_launch_op *ops, int op_count,
    const visjail_fd *fds, int fd_count) {
    char blob[CAP * 4];
    size_t used = 0;
    for (; *args; args++) {
        size_t length = strlen(*args) + 1;
        CHECK(used + length <= sizeof(blob));
        memcpy(blob + used, *args, length);
        used += length;
    }
    return visjail_spawn_v2(blob, (int)used, "", 1, work, profile, VISJAIL_CONFINED, 0, 0, 0, 0,
                            ops, op_count, fds, fd_count, r, error, sizeof(error));
}

/* A stand-in for the gateway proxy: answers every request with 200. */
static DWORD WINAPI fake_proxy(void *argument) {
    SOCKET listener = (SOCKET)(UINT_PTR)argument, client;
    char request[CAP];
    static const char reply[] = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
    while ((client = accept(listener, NULL, NULL)) != INVALID_SOCKET) {
        int used = 0, count;
        while (used < CAP - 1 && (count = recv(client, request + used, CAP - 1 - used, 0)) > 0) {
            used += count;
            request[used] = '\0';
            if (strstr(request, "\r\n\r\n")) break;
        }
        send(client, reply, (int)sizeof(reply) - 1, 0);
        shutdown(client, SD_SEND);
        closesocket(client);
    }
    return 0;
}

/* The guest reaches the host proxy only through the jail relay, as on macOS and Linux. */
static void proxy(const char *guest) {
    WSADATA data;
    SOCKET listener;
    SOCKADDR_IN address = {0};
    int length = sizeof(address), r[4];
    char env[128], port[16], blob[CAP], out[CAP], err[CAP];
    size_t used;
    HANDLE thread;
    CHECK(WSAStartup(MAKEWORD(2, 2), &data) == 0);
    listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(listener != INVALID_SOCKET);
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(listener, (SOCKADDR *)&address, sizeof(address)) == 0 && listen(listener, 8) == 0);
    CHECK(getsockname(listener, (SOCKADDR *)&address, &length) == 0);
    thread = CreateThread(NULL, 0, fake_proxy, (void *)(UINT_PTR)listener, 0, NULL);
    CHECK(thread != NULL);
    CHECK(sprintf_s(port, sizeof(port), "%u", ntohs(address.sin_port)) > 0);
    length = sprintf_s(env, sizeof(env), "HTTP_PROXY=http://t:vis@127.0.0.1:%s", port);
    CHECK(length > 0);
    used = strlen(guest) + 1;
    memcpy(blob, guest, used);
    memcpy(blob + used, "proxy", 6);
    used += 6;
    memcpy(blob + used, port, strlen(port) + 1);
    used += strlen(port) + 1;
    CHECK(visjail_spawn(blob, (int)used, env, length + 1, work, profile, VISJAIL_CONFINED,
          0, 0, ntohs(address.sin_port), 0, r, error, sizeof(error)) == 0);
    CHECK(visjail_close(r[1]) == 0);
    capture(r[2], out);
    capture(r[3], err);
    if (*err) fputs(err, stderr);
    CHECK(strstr(out, "PROXY_OK") != NULL);
    wait_exit(r[0], 0);
    CHECK(visjail_close(r[2]) == 0 && visjail_close(r[3]) == 0);
    /* One context serves one proxy port. */
    error[0] = '\0';
    CHECK(visjail_spawn(blob, (int)used, env, length + 1, work, profile, VISJAIL_CONFINED,
          0, 0, ntohs(address.sin_port) == 1 ? 2 : 1, 0, r, error, sizeof(error)) < 0);
    error[0] = '\0';
    closesocket(listener);
    CHECK(WaitForSingleObject(thread, 10000) == WAIT_OBJECT_0 && CloseHandle(thread));
    WSACleanup();
}

/* Launch operations and a passed handle reach the confined guest. */
static void launch(const char *guest) {
    const int64_t memory = 256LL << 20;
    const visjail_launch_op ops[] = {
        {VISJAIL_SETPGID, 0, 0, 0}, {VISJAIL_NICE, 0, 4, 0}, {VISJAIL_NICE, 0, 3, 0},
        {VISJAIL_SETRLIMIT, VISJAIL_RLIMIT_AS, memory, memory},
        {VISJAIL_SETRLIMIT, VISJAIL_RLIMIT_DATA, memory * 2, memory * 4},
        {VISJAIL_SETRLIMIT, VISJAIL_RLIMIT_CPU, 60, 60}, {VISJAIL_SETRLIMIT, VISJAIL_RLIMIT_NPROC, 2, 2}};
    SECURITY_ATTRIBUTES inheritable = {sizeof(inheritable), NULL, TRUE};
    HANDLE pipe_read = NULL, pipe_write = NULL, child;
    char handle_text[32], memory_text[32], out[CAP], err[CAP], seen[64] = {0};
    DWORD count = 0;
    int r[4];
    CHECK(CreatePipe(&pipe_read, &pipe_write, &inheritable, 0));
    CHECK(SetHandleInformation(pipe_read, HANDLE_FLAG_INHERIT, 0));
    visjail_fd map = {(int)(INT_PTR)pipe_write, (int)(INT_PTR)pipe_write};
    CHECK(sprintf_s(handle_text, sizeof(handle_text), "%d", map.source_fd) > 0);
    CHECK(sprintf_s(memory_text, sizeof(memory_text), "%lld", (long long)memory) > 0);
    const char *args[] = {guest, "launch", handle_text, memory_text, NULL};
    CHECK(spawn_v2(r, args, ops, (int)(sizeof(ops) / sizeof(ops[0])), &map, 1) == 0);
    CHECK(CloseHandle(pipe_write));
    child = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, (DWORD)visjail_windows_pid(r[0]));
    CHECK(child != NULL && GetPriorityClass(child) == BELOW_NORMAL_PRIORITY_CLASS);
    CHECK(CloseHandle(child));
    CHECK(visjail_close(r[1]) == 0);
    capture(r[2], out);
    capture(r[3], err);
    if (*err) fputs(err, stderr);
    CHECK(strstr(out, "PASS") != NULL && !strstr(err, "FAIL"));
    CHECK(ReadFile(pipe_read, seen, sizeof(seen) - 1, &count, NULL) && count == 7 && !memcmp(seen, "HANDLE\n", 7));
    wait_exit(r[0], 0);
    CHECK(visjail_close(r[2]) == 0 && visjail_close(r[3]) == 0);
    CHECK(CloseHandle(pipe_read));
}

/* Nice 10-19 is idle priority, and the CPU limit ends a busy guest early. */
static void cpu_limit(const char *guest) {
    const visjail_launch_op ops[] = {{VISJAIL_NICE, 0, 12, 0}, {VISJAIL_SETRLIMIT, VISJAIL_RLIMIT_CPU, 1, 1}};
    const char *args[] = {guest, "spin", NULL};
    ULONGLONG deadline;
    HANDLE child;
    int r[4], status = 0, waited;
    CHECK(spawn_v2(r, args, ops, 2, NULL, 0) == 0);
    child = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, (DWORD)visjail_windows_pid(r[0]));
    CHECK(child != NULL && GetPriorityClass(child) == IDLE_PRIORITY_CLASS);
    CHECK(CloseHandle(child));
    CHECK(visjail_close(r[1]) == 0);
    deadline = GetTickCount64() + 20000;
    while ((waited = visjail_wait(r[0], 1, &status)) == 0 && GetTickCount64() < deadline) Sleep(10);
    CHECK(waited == 1 && status != 0);
    CHECK(visjail_close(r[2]) == 0 && visjail_close(r[3]) == 0);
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

static void make_file(const wchar_t *path) {
    DWORD written = 0;
    HANDLE file = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(file != INVALID_HANDLE_VALUE && WriteFile(file, "host\n", 5, &written, NULL) && written == 5);
    CHECK(CloseHandle(file));
}

/* After destroy no package ACE and no mandatory label remain on a former grant. */
static void released(const wchar_t *path) {
    PSECURITY_DESCRIPTOR descriptor = NULL;
    PACL dacl = NULL, sacl = NULL;
    CHECK(GetNamedSecurityInfoW(path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION,
        NULL, NULL, &dacl, &sacl, &descriptor) == ERROR_SUCCESS);
    CHECK(!sacl || sacl->AceCount == 0);
    for (DWORD i = 0; dacl && i < dacl->AceCount; i++) {
        ACCESS_ALLOWED_ACE *ace;
        PSID sid;
        CHECK(GetAce(dacl, i, (void **)&ace));
        sid = (PSID)&ace->SidStart;
        CHECK(!(GetSidIdentifierAuthority(sid)->Value[5] == 15 && *GetSidSubAuthorityCount(sid) > 2 &&
                *GetSidSubAuthority(sid, 0) == 2));
    }
    LocalFree(descriptor);
}

int wmain(int argc, wchar_t **argv) {
    wchar_t path[CAP];
    char directory[CAP], source[CAP], input[CAP], guest[CAP], app[CAP], staged[CAP];
    int refused[4];
    CHECK(argc == 4);
    CHECK(visjail_abi_version() == 2);
    {
        /* Operations Windows cannot enforce, and malformed maps, fail before launch. */
        const visjail_launch_op umask_op = {VISJAIL_UMASK, 0, 022, 0};
        const visjail_launch_op signal_op = {VISJAIL_RESET_SIGNAL, 2, 0, 0};
        const visjail_launch_op core_op = {VISJAIL_SETRLIMIT, 4, 0, 0};
        const visjail_launch_op nice_op = {VISJAIL_NICE, 0, 20, 0};
        const visjail_launch_op group_op = {VISJAIL_SETPGID, 0, 0, 0};
        SECURITY_ATTRIBUTES inheritable = {sizeof(inheritable), NULL, TRUE};
        HANDLE pipe_read = NULL, pipe_write = NULL;
        char message[160];
        CHECK(launch_refused(&umask_op, 1, NULL, 0, 0, message, sizeof message) == -(int)ERROR_NOT_SUPPORTED);
        CHECK(refused_result() && strstr(message, "umask"));
        CHECK(launch_refused(&signal_op, 1, NULL, 0, 0, message, sizeof message) == -(int)ERROR_NOT_SUPPORTED);
        CHECK(strstr(message, "signal"));
        CHECK(launch_refused(&core_op, 1, NULL, 0, 0, message, sizeof message) == -(int)ERROR_NOT_SUPPORTED);
        CHECK(strstr(message, "resource"));
        CHECK(launch_refused(&nice_op, 1, NULL, 0, 0, message, sizeof message) == -(int)ERROR_INVALID_PARAMETER);
        CHECK(launch_refused(&group_op, 1, NULL, 0, VISJAIL_PTY, message, sizeof message) ==
              -(int)ERROR_INVALID_PARAMETER && strstr(message, "PTY"));
        CHECK(CreatePipe(&pipe_read, &pipe_write, &inheritable, 0));
        visjail_fd map = {(int)(INT_PTR)pipe_write, (int)(INT_PTR)pipe_write + 4};
        CHECK(launch_refused(NULL, 0, &map, 1, 0, message, sizeof message) == -(int)ERROR_INVALID_PARAMETER);
        CHECK(refused_result() && strstr(message, "equal"));
        map.target_fd = map.source_fd = 0;
        CHECK(launch_refused(NULL, 0, &map, 1, 0, message, sizeof message) == -(int)ERROR_INVALID_PARAMETER);
        CHECK(SetHandleInformation(pipe_write, HANDLE_FLAG_INHERIT, 0));
        map.target_fd = map.source_fd = (int)(INT_PTR)pipe_write;
        CHECK(launch_refused(NULL, 0, &map, 1, 0, message, sizeof message) == -(int)ERROR_INVALID_PARAMETER);
        CHECK(strstr(message, "inheritable"));
        CHECK(CloseHandle(pipe_write) && CloseHandle(pipe_read));
        CHECK(launch_refused(NULL, 0, &map, 1, 0, message, sizeof message) == -(int)ERROR_INVALID_HANDLE);
    }
    const char *caps = visjail_capabilities();
    CHECK(strstr(caps, "\"launch_ops\"") && strstr(caps, "\"pass_fds\""));
    CHECK(strstr(caps, "\"platform\":\"windows\"") && strstr(caps, "\"profile\":\"copy-in\"") &&
          strstr(caps, "\"network_off\"") && strstr(caps, "\"proxy_port\"") &&
          !strstr(caps, "\"inbound_port\""));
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
    /* Host directories next to the jail directory: one writable tree, one readable tree. */
    wchar_t root[CAP], granted[CAP], nested[CAP], existing[CAP], created[CAP], readable[CAP], read_file[CAP],
        read_new[CAP], moved[CAP], readable_exe[CAP], writable_exe[CAP];
    char granted8[CAP], nested8[CAP], existing8[CAP], created8[CAP], readable8[CAP], read_file8[CAP], read_new8[CAP];
    char readable_exe8[CAP], writable_exe8[CAP];
    wchar_t *slash = NULL;
    CHECK(wcscpy_s(root, CAP, argv[1]) == 0 && (slash = wcsrchr(root, L'\\')) != NULL);
    *slash = 0;
    CHECK(swprintf_s(granted, CAP, L"%ls\\grant-write", root) > 0 &&
          swprintf_s(nested, CAP, L"%ls\\nested", granted) > 0 &&
          swprintf_s(existing, CAP, L"%ls\\existing.txt", nested) > 0 &&
          swprintf_s(created, CAP, L"%ls\\created.txt", nested) > 0 &&
          swprintf_s(readable, CAP, L"%ls\\grant-read", root) > 0 &&
          swprintf_s(read_file, CAP, L"%ls\\file.txt", readable) > 0 &&
          swprintf_s(read_new, CAP, L"%ls\\new.txt", readable) > 0 &&
          swprintf_s(moved, CAP, L"%ls\\grant-moved", root) > 0);
    CHECK(CreateDirectoryW(granted, NULL) && CreateDirectoryW(nested, NULL) && CreateDirectoryW(readable, NULL));
    CHECK(swprintf_s(readable_exe, CAP, L"%ls\\guest.exe", readable) > 0 &&
          swprintf_s(writable_exe, CAP, L"%ls\\guest.exe", granted) > 0);
    CHECK(CopyFileW(argv[2], readable_exe, TRUE) && CopyFileW(argv[2], writable_exe, TRUE));
    utf8(readable_exe, readable_exe8); utf8(writable_exe, writable_exe8);
    make_file(existing); make_file(read_file);
    utf8(granted, granted8); utf8(nested, nested8); utf8(existing, existing8); utf8(created, created8);
    utf8(readable, readable8); utf8(read_file, read_file8); utf8(read_new, read_new8);
    CHECK(visjail_windows_grant(context, directory, 1, error, sizeof(error)) < 0);
    CHECK(visjail_windows_grant(context, work, 1, error, sizeof(error)) < 0);
    CHECK(visjail_windows_grant(context, "C:\\", 0, error, sizeof(error)) < 0);
    CHECK(visjail_windows_grant(context, granted8, 2, error, sizeof(error)) < 0);
    CHECK(visjail_windows_grant(context, granted8, 1, error, sizeof(error)) == 0);
    CHECK(visjail_windows_grant(context, nested8, 0, error, sizeof(error)) < 0);
    CHECK(visjail_windows_grant(context, readable8, 0, error, sizeof(error)) == 0);
    {
        BOOL renamed = MoveFileW(granted, moved);
        DWORD code = GetLastError();
        if (renamed || code != ERROR_SHARING_VIOLATION) fprintf(stderr, "RENAME=%d CODE=%lu\n", renamed, code);
        CHECK(!renamed && code == ERROR_SHARING_VIOLATION);
    }
    CHECK(visjail_windows_seal(context, error, sizeof(error)) == 0);
    utf8(moved, read_new8);
    CHECK(visjail_windows_grant(context, read_new8, 0, error, sizeof(error)) < 0);
    utf8(read_new, read_new8);
    error[0] = '\0';
    CHECK(visjail_spawn(guest, (int)strlen(guest) + 1, "", 1, NULL, profile,
        VISJAIL_CONFINED, 0, 0, 0, 1, refused, error, sizeof(error)) < 0);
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
    {
        const char *read_program[] = {readable_exe8, "grant-read", read_file8, read_new8, NULL};
        const char *write_program[] = {writable_exe8, "token", NULL};
        CHECK(spawn_in(refused, write_program, work) < 0);
        error[0] = '\0';
        probe(read_program);
    }
    {
        /* An administrator-installed program runs from Program Files without a copy. */
        PWSTR files = NULL;
        wchar_t pwsh[CAP];
        char pwsh8[CAP], out[CAP], err[CAP];
        int r[4];
        CHECK(SUCCEEDED(SHGetKnownFolderPath(&FOLDERID_ProgramFiles, 0, NULL, &files)));
        CHECK(swprintf_s(pwsh, CAP, L"%ls\\PowerShell\\7\\pwsh.exe", files) > 0);
        CoTaskMemFree(files);
        utf8(pwsh, pwsh8);
        const char *program[] = {pwsh8, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command",
            "$f = Join-Path ([Environment]::CurrentDirectory) existing.txt; Add-Content -LiteralPath $f pwsh; "
            "if ((Get-Content -LiteralPath $f) -contains 'pwsh') { 'PASS' }", NULL};
        CHECK(spawn_in(r, program, nested8) == 0);
        CHECK(visjail_close(r[1]) == 0);
        capture(r[2], out);
        capture(r[3], err);
        if (*err) fputs(err, stderr);
        CHECK(strstr(out, "PASS") != NULL);
        wait_exit(r[0], 0);
        CHECK(visjail_close(r[2]) == 0 && visjail_close(r[3]) == 0);
        /* An unstaged program outside System32 and Program Files stays refused. */
        const char *unstaged[] = {source, "token", NULL};
        CHECK(spawn_in(r, unstaged, work) < 0);
        error[0] = '\0';
    }
    {
        char private_work[CAP];
        const char *write_grant[] = {guest, "grant-write", existing8, created8, NULL};
        const char *read_grant[] = {guest, "grant-read", read_file8, read_new8, NULL};
        CHECK(strcpy_s(private_work, CAP, work) == 0 && strcpy_s(work, CAP, nested8) == 0);
        probe(write_grant);
        CHECK(strcpy_s(work, CAP, private_work) == 0);
        probe(read_grant);
    }
    proxy(guest);
    tree(guest);
    launch(guest);
    cpu_limit(guest);
    CHECK(visjail_windows_destroy(context) == 0);
    context = 0;
    released(granted); released(existing); released(readable); released(read_file); released(readable_exe);
    CHECK(MoveFileW(granted, moved));
    puts(caps);
    puts("PASS Windows copy-in, host grants, denial, sealed metadata and process-tree cleanup");
    return 0;
}

/* Trusted, short-lived desktop creator. It accepts only inherited IPC handles and a profile. */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <errno.h>
#include <stdio.h>
#include "windows_pump.h"
#include "windows_ui.h"

static HANDLE inherited_handle(const wchar_t *text) {
    wchar_t *end;
    unsigned long long value;
    DWORD flags;
    if (!text || *text < L'0' || *text > L'9') return NULL;
    errno = 0;
    value = wcstoull(text, &end, 10);
    if (errno || *end || !value || value > UINTPTR_MAX ||
        !GetHandleInformation((HANDLE)(uintptr_t)value, &flags) || !(flags & HANDLE_FLAG_INHERIT)) return NULL;
    return (HANDLE)(uintptr_t)value;
}

/* Proxy relay. It runs inside the AppContainer, which cannot reach host loopback:
 * it listens on the container's 127.0.0.1, prints its port on stdout, and joins each
 * connection to the host bridge socket file named in argv[2]. */
static int relay(const wchar_t *socket_path) {
    WSADATA data;
    struct sockaddr_un bridge;
    struct sockaddr_in local;
    int length = sizeof(local);
    char line[16];
    DWORD written;
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    SOCKET listener;
    if (WSAStartup(MAKEWORD(2, 2), &data) || !visjail_unix_address(socket_path, &bridge)) return 1;
    listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listener == INVALID_SOCKET) return 1;
    ZeroMemory(&local, sizeof(local));
    local.sin_family = AF_INET;
    local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(listener, (struct sockaddr *)&local, sizeof(local)) || listen(listener, SOMAXCONN) ||
        getsockname(listener, (struct sockaddr *)&local, &length)) return 1;
    length = _snprintf_s(line, sizeof(line), _TRUNCATE, "%u\n", (unsigned)ntohs(local.sin_port));
    if (length <= 0 || !WriteFile(out, line, (DWORD)length, &written, NULL) || written != (DWORD)length) return 1;
    CloseHandle(out);
    for (;;) {
        SOCKET client = accept(listener, NULL, NULL), host;
        if (client == INVALID_SOCKET) return 1;
        host = socket(AF_UNIX, SOCK_STREAM, 0);
        if (host == INVALID_SOCKET || connect(host, (struct sockaddr *)&bridge, sizeof(bridge))) {
            if (host != INVALID_SOCKET) closesocket(host);
            closesocket(client);
            continue;
        }
        visjail_pump_start(client, host);
    }
}

int wmain(int argc, wchar_t **argv) {
    HANDLE mapping = NULL, ready = NULL, ack = NULL;
    VisjailUiTransfer *shared = NULL, request;
    VisjailUiSecurity security = {0};
    HWINSTA station = NULL;
    HDESK desktop = NULL;
    PSID sid = NULL;
    wchar_t station_name[256];
    SECURITY_ATTRIBUTES attributes = {sizeof(attributes), NULL, FALSE};
    DWORD error = ERROR_INVALID_PARAMETER;
    int result = 1;
    if (argc == 3 && !wcscmp(argv[1], L"relay")) return relay(argv[2]);
    if (argc != 4 || !(mapping = inherited_handle(argv[1])) || !(ready = inherited_handle(argv[2])) ||
        !(ack = inherited_handle(argv[3])) || mapping == ready || mapping == ack || ready == ack) goto done;
    if (!SetHandleInformation(mapping, HANDLE_FLAG_INHERIT, 0) ||
        !SetHandleInformation(ready, HANDLE_FLAG_INHERIT, 0) ||
        !SetHandleInformation(ack, HANDLE_FLAG_INHERIT, 0)) goto done;
    shared = MapViewOfFile(mapping, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, sizeof(*shared));
    if (!shared) goto done;
    memcpy(&request, shared, sizeof(request));
    if (request.version != VISJAIL_UI_VERSION || request.size != sizeof(request) ||
        request.error != ERROR_IO_PENDING || request.station || request.desktop || !ui_profile_valid(request.profile)) goto reply;
    if (FAILED(DeriveAppContainerSidFromAppContainerName(request.profile, &sid)) || !sid) {
        error = ERROR_INVALID_SID; goto reply;
    }
    if (!ui_object(GetProcessWindowStation(), L"WindowStation", station_name, sizeof(station_name)) ||
        !(station = OpenWindowStationW(station_name, FALSE, WINSTA_READATTRIBUTES)) ||
        !ui_security_init(&security, sid)) { error = GetLastError(); goto reply; }
    attributes.lpSecurityDescriptor = &security.descriptor;
    desktop = CreateDesktopW(request.profile, NULL, NULL, 0, VISJAIL_UI_DESKTOP_RIGHTS, &attributes);
    if (!desktop || !ui_desktop_valid(desktop, request.profile, &security)) { error = GetLastError(); goto reply; }
    memcpy(shared->station_name, station_name, (wcslen(station_name) + 1) * sizeof(wchar_t));
    shared->station = (uintptr_t)station;
    shared->desktop = (uintptr_t)desktop;
    error = ERROR_SUCCESS;
 reply:
    shared->error = error;
    /* The host pulls handles while these originals remain alive, then acknowledges. */
    if (SetEvent(ready) && WaitForSingleObject(ack, VISJAIL_UI_TIMEOUT) == WAIT_OBJECT_0 && !error) result = 0;
 done:
    if (desktop && !CloseDesktop(desktop)) result = 1;
    if (station && !CloseWindowStation(station)) result = 1;
    ui_security_free(&security);
    if (sid) FreeSid(sid);
    if (shared) UnmapViewOfFile(shared);
    if (ack && ack != mapping && ack != ready) CloseHandle(ack);
    if (ready && ready != mapping) CloseHandle(ready);
    if (mapping) CloseHandle(mapping);
    return result;
}

/* Byte pump between two connected stream sockets, shared by the host bridge and
 * the in-container relay. Each connection runs on its own thread and owns both sockets. */
#ifndef VISJAIL_WINDOWS_PUMP_H
#define VISJAIL_WINDOWS_PUMP_H
#include <winsock2.h>
#include <ws2tcpip.h>
#include <afunix.h>
#include <stdlib.h>

typedef struct VisjailPump { SOCKET a, b; } VisjailPump;

static int visjail_send_all(SOCKET s, const char *data, int length) {
    while (length > 0) {
        int sent = send(s, data, length, 0);
        if (sent <= 0) return 0;
        data += sent; length -= sent;
    }
    return 1;
}

static DWORD WINAPI visjail_pump(void *argument) {
    VisjailPump pump = *(VisjailPump *)argument;
    char *buffer = malloc(16384);
    int open_a = 1, open_b = 1;
    free(argument);
    while (buffer && (open_a || open_b)) {
        fd_set ready;
        FD_ZERO(&ready);
        if (open_a) FD_SET(pump.a, &ready);
        if (open_b) FD_SET(pump.b, &ready);
        if (select(0, &ready, NULL, NULL, NULL) <= 0) break;
        if (open_a && FD_ISSET(pump.a, &ready)) {
            int got = recv(pump.a, buffer, 16384, 0);
            if (got < 0) break;
            if (!got) { open_a = 0; shutdown(pump.b, SD_SEND); }
            else if (!visjail_send_all(pump.b, buffer, got)) break;
        }
        if (open_b && FD_ISSET(pump.b, &ready)) {
            int got = recv(pump.b, buffer, 16384, 0);
            if (got < 0) break;
            if (!got) { open_b = 0; shutdown(pump.a, SD_SEND); }
            else if (!visjail_send_all(pump.a, buffer, got)) break;
        }
    }
    free(buffer);
    closesocket(pump.a); closesocket(pump.b);
    return 0;
}

/* Start a thread that pumps a and b and then closes both. On failure both close now. */
static int visjail_pump_start(SOCKET a, SOCKET b) {
    VisjailPump *pump = malloc(sizeof(*pump));
    HANDLE thread = NULL;
    if (pump) {
        pump->a = a; pump->b = b;
        thread = CreateThread(NULL, 0, visjail_pump, pump, 0, NULL);
        if (thread) { CloseHandle(thread); return 1; }
        free(pump);
    }
    closesocket(a); closesocket(b);
    return 0;
}

/* UTF-8 AF_UNIX address of a socket file; 0 when the path does not fit. */
static int visjail_unix_address(const wchar_t *path, struct sockaddr_un *address) {
    ZeroMemory(address, sizeof(*address));
    address->sun_family = AF_UNIX;
    return WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, path, -1, address->sun_path,
        (int)sizeof(address->sun_path), NULL, NULL) > 0;
}
#endif

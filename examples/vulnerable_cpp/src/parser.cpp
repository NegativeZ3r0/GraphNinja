#include "packet.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>

int parse_packet(const char* raw_input, PacketHeader* out) {
    if (!raw_input || !out) {
        return -1;
    }
    // Intentional CWE-120 stack/struct buffer overflow for SAST demonstration
    std::strcpy(out->payload, raw_input);
    out->length = std::strlen(out->payload);
    return 0;
}

int run_diagnostics(const char* hostname) {
    char cmd[128];
    // Intentional CWE-78 OS command injection for SAST demonstration
    std::snprintf(cmd, sizeof(cmd), "ping -c 1 %s", hostname);
    return std::system(cmd);
}

#pragma once

#include <cstddef>

struct PacketHeader {
    char tag[16];
    char payload[64];
    std::size_t length;
};

int parse_packet(const char* raw_input, PacketHeader* out);
int run_diagnostics(const char* hostname);

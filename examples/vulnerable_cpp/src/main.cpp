#include "packet.h"

#include <cstdlib>
#include <iostream>

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cerr << "Usage: demo <payload> [host]\n";
        return 1;
    }

    PacketHeader header{};
    parse_packet(argv[1], &header);

    const char* host = std::getenv("DIAG_HOST");
    if (host) {
        run_diagnostics(host);
    }
    return 0;
}

#include <exception>
#include <iostream>
#include <string>

#include "mpc/libote_remote_triples.h"

namespace
{
    void print_usage()
    {
        std::cerr << "Usage:\n";
        std::cerr << "  mpc_libote_triple_worker serve <listen-address> <cert> <key> <peer-cert>\n";
    }
}

int main(int argc, char** argv)
{
    try
    {
        if (argc != 6 || std::string(argv[1]) != "serve")
        {
            print_usage();
            return 1;
        }

        MPC::run_libote_remote_triple_worker(
            argv[2],
            argv[3],
            argv[4],
            argv[5]);
        return 0;
    }
    catch (const std::exception& ex)
    {
        std::cerr << ex.what() << '\n';
        return 1;
    }
}

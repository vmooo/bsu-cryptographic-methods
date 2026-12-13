#include "camellia/cli.hpp"

#include <iostream>

int main(int argc, char** argv) {
    return camellia::runCli(argc, argv, std::cout, std::cerr);
}

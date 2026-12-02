#include "gf2m.h"

#include <exception>
#include <iostream>

int main() {
    try {
        return gf2m::run();
    } catch (const std::exception& e) {
        std::cerr << "Fatal: " << e.what() << '\n';
        return 1;
    }
}
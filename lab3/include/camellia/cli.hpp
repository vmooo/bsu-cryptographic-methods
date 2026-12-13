#pragma once

#include <ostream>

namespace camellia {

/// Command-line entry point.  Returns a process exit status.
int runCli(int argc, char** argv, std::ostream& out, std::ostream& err);

}  // namespace camellia

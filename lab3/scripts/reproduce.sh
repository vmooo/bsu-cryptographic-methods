#!/usr/bin/env bash
# Reproduce the complete lab3 build, test, experiment and mutation workflow.
#
# Usage:
#   lab3/scripts/reproduce.sh
#   OPENSSL_ROOT_DIR=/path/to/openssl lab3/scripts/reproduce.sh
#
# The OpenSSL reference tests are built only when OpenSSL development files are
# available; all other tests still run when it is absent.

set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
lab3_dir="$(cd "${script_dir}/.." && pwd)"
repo_dir="$(cd "${lab3_dir}/.." && pwd)"
build_dir="${lab3_dir}/build"
results_dir="${lab3_dir}/experiments/results"

cmake_args=(-S "${lab3_dir}" -B "${build_dir}" -DCMAKE_BUILD_TYPE=Release)
if [[ -n "${OPENSSL_ROOT_DIR:-}" ]]; then
    cmake_args+=("-DOPENSSL_ROOT_DIR=${OPENSSL_ROOT_DIR}")
fi

cmake "${cmake_args[@]}"
cmake --build "${build_dir}" -j"$(nproc)"
ctest --test-dir "${build_dir}" --output-on-failure

rm -rf "${results_dir}"
"${build_dir}/lab3" selftest --verbose
"${build_dir}/lab3_experiments" "${results_dir}"
python3 "${script_dir}/plot_results.py" "${results_dir}"
python3 "${script_dir}/mutation_test.py"

echo
echo "Reproduction complete:"
echo "  build:      ${build_dir}"
echo "  results:    ${results_dir}"
echo "  mutation:   ${lab3_dir}/experiments/mutation_log.md"

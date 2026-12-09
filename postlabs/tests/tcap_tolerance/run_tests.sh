#!/bin/bash
# Usage: run_tests.sh [fuzz_iterations]
# Applies postlabs/patching/asn1c/ber_tolerance_hook.patch to a copy of this
# repository's skeletons, generates a minimal TCAP codec from tcap_test.asn
# with postlabs/asn1c, builds it with postlabs/tcap_tolerance and the tests
# under AddressSanitizer and UBSan, and runs them. The repository is not
# modified; everything is built in a temporary directory.
# Needs postlabs/asn1c (run postlabs/build_asn1c.sh first).

set -euo pipefail

script_path="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
postlabs="$( cd "${script_path}/../.." && pwd )"
repo="${postlabs%/*}"
patch_file="${postlabs}/patching/asn1c/ber_tolerance_hook.patch"
ASN1C="${ASN1C:-${postlabs}/asn1c}"
CC="${CC:-cc}"
iterations="${1:-200000}"

if [ ! -x "${ASN1C}" ]; then
    echo "error: ${ASN1C} not found; run ${postlabs}/build_asn1c.sh first" >&2
    exit 1
fi

work="$(mktemp -d "${TMPDIR:-/tmp}/tcap_tolerance.XXXXXX")"
trap 'rm -rf "${work}"' EXIT

cp -r "${repo}/skeletons" "${work}/skeletons"
(cd "${work}" && patch -s -p1 --no-backup-if-mismatch < "${patch_file}")

mkdir "${work}/gen"
(cd "${work}/gen" && "${ASN1C}" -S "${work}/skeletons" -pdu=all \
    -no-gen-OER -fcompound-names -findirect-choice -no-gen-example \
    "${script_path}/tcap_test.asn" > "${work}/asn1c.log" 2>&1) || {
    cat "${work}/asn1c.log" >&2
    exit 1
}

# Module sources are tab-indented lines, skeleton sources ASN_MODULE_SRCS+= lines.
srcs=$(sed -n -e 's/^\t*\([A-Za-z0-9_-]*\.c\).*/\1/p' \
    -e 's/^ASN_MODULE_SRCS+=\([A-Za-z0-9_-]*\.c\)$/\1/p' \
    "${work}/gen/Makefile.am.libasncodec")
cflags="-std=gnu99 -g -O1 -Wall -Wextra -Wno-unused-parameter
        -Wno-missing-field-initializers -fsanitize=address,undefined
        -fno-sanitize-recover=undefined -fno-omit-frame-pointer
        -DASN_DISABLE_OER_SUPPORT"
objs=""
for s in ${srcs}; do
    o="${work}/gen/${s%.c}.o"
    ${CC} ${cflags} -w -I"${work}/gen" -c "${work}/gen/${s}" -o "${o}" &
    objs="${objs} ${o}"
    # Bound parallel jobs.
    while [ "$(jobs -rp | wc -l)" -ge "$(nproc 2>/dev/null || echo 4)" ]; do
        wait -n
    done
done
wait

${CC} ${cflags} -Werror -I"${work}/gen" -I"${postlabs}/tcap_tolerance" \
    "${postlabs}/tcap_tolerance/tcap_tolerance.c" \
    "${script_path}/test_tcap_tolerance.c" \
    ${objs} -lm -o "${work}/test_tcap_tolerance"

ASAN_OPTIONS=detect_leaks=1 "${work}/test_tcap_tolerance" "${iterations}"

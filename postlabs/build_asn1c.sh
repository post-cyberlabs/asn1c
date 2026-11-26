#!/bin/bash
# Usage: build_asn1c.sh [--clean]
# Builds asn1c from this repository and places the executable at
# postlabs/asn1c. Skeletons and standard modules are installed into
# postlabs/.asn1c-install/share/asn1c, which the binary finds through its
# compiled-in DATADIR.

set -e

script_path="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
repo_path="${script_path%/*}"
install_dir="${script_path}/.asn1c-install"
jobs=$(nproc 2>/dev/null || echo 4)

cd "${repo_path}"

if [ "$1" = "--clean" ] && [ -f Makefile ]; then
    make distclean || true
fi

if [ ! -f configure ] || [ ! -f Makefile.in ] || [ ! -f asn1c/Makefile.in ]; then
    # On some hosts automake 1.16 segfaults (signal 11) while exiting after it
    # has already written every Makefile.in; tolerate that and verify below.
    autoreconf -iv || echo "autoreconf exited with $?; checking outputs"
    for am in $(find . -name Makefile.am -not -path './postlabs/*'); do
        if [ ! -f "${am%.am}.in" ]; then
            echo "error: ${am%.am}.in was not generated" >&2
            exit 1
        fi
    done
    [ -f configure ] || { echo "error: configure was not generated" >&2; exit 1; }
fi

# Reconfigure when there is no Makefile or the prefix differs.
if [ ! -f Makefile ] || ! grep -q "^prefix = ${install_dir}\$" Makefile; then
    ./configure --prefix="${install_dir}"
fi

make -j"${jobs}"
make install

cp "${install_dir}/bin/asn1c" "${script_path}/asn1c"
echo "asn1c installed at ${script_path}/asn1c"
"${script_path}/asn1c" -version

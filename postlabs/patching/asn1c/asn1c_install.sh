#!/bin/bash

script_path="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )";
endeavour_path="${script_path%/*}"

cp ${endeavour_path}/asn1c/fix_gsmmap_error.patch /tmp/
cd /tmp
rm -rf asn1c
git clone https://github.com/mouse07410/asn1c.git
cd /tmp/asn1c
git checkout 08b293e8aa342d465d26805d1d66f3595b2ce261
git apply /tmp/fix_gsmmap_error.patch
autoreconf -iv
./configure
make -j`nproc`
make install

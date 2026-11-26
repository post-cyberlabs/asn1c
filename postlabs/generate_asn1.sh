#!/bin/bash
# Usage: generate_asn1.sh [out_dir]
# Generates the ASN.1 codecs from the protocol folders in postlabs/ into
# out_dir/include and out_dir/libs (default: postlabs/out). Generated sources
# are kept in out_dir/src. Uses postlabs/asn1c (see build_asn1c.sh).

set -e

script_path="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )";
asn1_dir="${script_path}"
out_dir=$(mkdir -p "${1:-$asn1_dir/out}" && cd "${1:-$asn1_dir/out}" && pwd)
ASN1C="${ASN1C:-${script_path}/asn1c}"

if [ ! -x "${ASN1C}" ]; then
    echo "error: ${ASN1C} not found; run ${script_path}/build_asn1c.sh first" >&2
    exit 1
fi

ASN1_TCAP_SRC_DIR=${asn1_dir}/tcap
ASN1_GSM_MAP_SRC_DIR=${asn1_dir}/gsm_map
ASN1_CAP_SRC_DIR=${asn1_dir}/camel
ASN1_NGAP_SRC_DIR=${asn1_dir}/ngap

rm -rf "${out_dir}/include" "${out_dir}/libs" "${out_dir}/src"
mkdir -p "${out_dir}/src"
cd "${out_dir}/src"
"${ASN1C}" -pdu=all \
      -no-gen-OER \
      -fcompound-names \
      -fno-include-deps \
      -findirect-choice \
      ${ASN1_TCAP_SRC_DIR}/DialoguePDUs.asn \
      ${ASN1_TCAP_SRC_DIR}/tcap.asn \
      ${ASN1_TCAP_SRC_DIR}/UnidialoguePDUs.asn \
      ${ASN1_GSM_MAP_SRC_DIR}/GSMMAP.asn \
      ${ASN1_GSM_MAP_SRC_DIR}/MAP-MS-DataTypes.asn \
      ${ASN1_GSM_MAP_SRC_DIR}/MAP-SS-DataTypes.asn \
      ${ASN1_GSM_MAP_SRC_DIR}/MAP-GR-DataTypes.asn \
      ${ASN1_GSM_MAP_SRC_DIR}/MAP-CommonDataTypes.asn \
      ${ASN1_GSM_MAP_SRC_DIR}/MAP-ExtensionDataTypes.asn \
      ${ASN1_GSM_MAP_SRC_DIR}/MAP-SS-Code.asn \
      ${ASN1_GSM_MAP_SRC_DIR}/MAP-BS-Code.asn \
      ${ASN1_GSM_MAP_SRC_DIR}/MAP-TS-Code.asn \
      ${ASN1_GSM_MAP_SRC_DIR}/MAP-ER-DataTypes.asn \
      ${ASN1_GSM_MAP_SRC_DIR}/MAP-OM-DataTypes.asn \
      ${ASN1_GSM_MAP_SRC_DIR}/MAP-CH-DataTypes.asn \
      ${ASN1_GSM_MAP_SRC_DIR}/MAP-DialogueInformation.asn \
      ${ASN1_GSM_MAP_SRC_DIR}/MAP-SM-DataTypes.asn \
      ${ASN1_GSM_MAP_SRC_DIR}/Nokia.asn \
      ${ASN1_GSM_MAP_SRC_DIR}/Ericsson.asn \
      ${ASN1_GSM_MAP_SRC_DIR}/MAP-LCS-DataTypes.asn \
      ${ASN1_CAP_SRC_DIR}/camel.asn \
      ${ASN1_NGAP_SRC_DIR}/NGAP-CommonDataTypes.asn \
      ${ASN1_NGAP_SRC_DIR}/NGAP-Constants.asn \
      ${ASN1_NGAP_SRC_DIR}/NGAP-Containers.asn \
      ${ASN1_NGAP_SRC_DIR}/NGAP-IEs.asn \
      ${ASN1_NGAP_SRC_DIR}/NGAP-PDU-Contents.asn \
      ${ASN1_NGAP_SRC_DIR}/NGAP-PDU-Descriptions.asn 

make -f converter-example.mk -j"$(nproc)"

mkdir -p ${out_dir}/libs
mkdir -p ${out_dir}/include

cp libasncodec.a ${out_dir}/libs/
cp *.h ${out_dir}/include/

echo "Generated: ${out_dir}/include, ${out_dir}/libs/libasncodec.a"


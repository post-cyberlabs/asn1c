/*
 * TCAP component identifier tolerance on top of asn1c BER decoding.
 *
 * Requires skeletons patched with
 * postlabs/patching/asn1c/ber_tolerance_hook.patch and a codec generated from
 * the TCAP/MAP schemas (TCMessage, Component, Invoke, ReturnResult,
 * ReturnError, Reject as in postlabs/gsm_map/GSMMAP.asn).
 *
 * tcap_decode_ber() decodes a TCMessage once, with hooks that accept the
 * component identifier deviations a lenient TCAP receiver may still execute
 * (issue 1443: 0xB1 sent in place of 0xA1):
 *
 *   identifier            strict result         tolerant reading
 *   A1 A2 A3 A4 A7        valid                 as is
 *   81 82 83 84 87        primitive form        A1..A7 (PRIMITIVE)
 *   B1 B2 B3 B4 B7        tag number + 16       A1..A7 (TAG_PLUS16)
 *   91 92 93 94 97        both                  A1..A7 (both kinds)
 *   anything else         unknown               rejected (UNKNOWN)
 *
 * A hook only runs where strict decoding would fail, so:
 *   TCAP_DECODE_STRICT    the message is valid BER for the schema;
 *   TCAP_DECODE_TOLERANT  decoded only because of the anomalies listed: the
 *                         message is malformed and must be flagged, never
 *                         treated as clean;
 *   TCAP_DECODE_FAILED    not decodable; any anomalies listed say why, and
 *                         the message must be raised as not classifiable.
 */
#ifndef POSTLABS_TCAP_TOLERANCE_H
#define POSTLABS_TCAP_TOLERANCE_H

#include <stddef.h>
#include <stdint.h>
#include <TCMessage.h>

#ifdef __cplusplus
extern "C" {
#endif

#define TCAP_TOLERANCE_MAX_ANOMALIES 16

/* Anomaly kinds, combined in tcap_anomaly_t.kind. */
#define TCAP_ANOMALY_TAG_PLUS16 0x1u  /* tag [17..20, 23] read as [1..4, 7] */
#define TCAP_ANOMALY_PRIMITIVE  0x2u  /* primitive form read as constructed */
#define TCAP_ANOMALY_UNKNOWN    0x4u  /* unknown identifier, not decoded */

typedef struct tcap_anomaly_s {
    size_t offset;           /* Identifier octet offset in the input buffer */
    uint8_t identifier;      /* First identifier octet as received */
    ber_tlv_tag_t tag;       /* Tag as received */
    ber_tlv_tag_t decoded_as;/* Tag the component was decoded as (= tag if not) */
    unsigned kind;           /* TCAP_ANOMALY_* bits */
} tcap_anomaly_t;

typedef enum tcap_decode_status_e {
    TCAP_DECODE_STRICT,
    TCAP_DECODE_TOLERANT,
    TCAP_DECODE_FAILED
} tcap_decode_status_e;

typedef struct tcap_decode_report_s {
    tcap_decode_status_e status;
    asn_dec_rval_t rval;     /* ber_decode() result; consumed may be < size */
    size_t anomaly_count;    /* Total found; may exceed the entries stored */
    tcap_anomaly_t anomalies[TCAP_TOLERANCE_MAX_ANOMALIES];
} tcap_decode_report_t;

/*
 * Decode buf as a TCMessage. On TCAP_DECODE_STRICT or TCAP_DECODE_TOLERANT,
 * *msg holds the result (free with ASN_STRUCT_FREE(asn_DEF_TCMessage, ...));
 * on TCAP_DECODE_FAILED, *msg is NULL. *msg must be NULL on entry.
 * Thread-safe: all state lives in the report.
 */
tcap_decode_status_e tcap_decode_ber(const void *buf, size_t size,
                                     TCMessage_t **msg,
                                     tcap_decode_report_t *report);

/*
 * The hook set tcap_decode_ber() uses, for callers that decode another PDU
 * type containing a ComponentPortion: bind it, set codec_ctx.ber_tolerance
 * to hooks, and call ber_decode() over the same buf and size. The report
 * collects anomalies only; its status and rval are left to the caller.
 */
typedef struct tcap_tolerance_state_s {
    const uint8_t *base;
    size_t size;
    tcap_decode_report_t *report;
} tcap_tolerance_state_t;

void tcap_tolerance_bind(asn_ber_tolerance_t *hooks,
                         tcap_tolerance_state_t *state,
                         const void *buf, size_t size,
                         tcap_decode_report_t *report);

#ifdef __cplusplus
}
#endif

#endif /* POSTLABS_TCAP_TOLERANCE_H */

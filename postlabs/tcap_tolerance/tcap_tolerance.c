/*
 * TCAP component identifier tolerance policy; see tcap_tolerance.h.
 */
#include <string.h>
#include <asn_internal.h>
#include <Component.h>
#include <Invoke.h>
#include <ReturnResult.h>
#include <ReturnError.h>
#include <Reject.h>
#include "tcap_tolerance.h"

#ifndef ASN__DEFAULT_STACK_MAX
#define ASN__DEFAULT_STACK_MAX 30000
#endif

/* Context-specific tag numbers of the Component alternatives (Q.773). */
static int
component_tag_number(unsigned number) {
    return number == 1 || number == 2 || number == 3 || number == 4
        || number == 7;
}

static int
is_component_type(const asn_TYPE_descriptor_t *td) {
    return td == &asn_DEF_Invoke || td == &asn_DEF_ReturnResult
        || td == &asn_DEF_ReturnError || td == &asn_DEF_Reject;
}

/* Merge by offset: one identifier octet gets one entry. */
static void
record(tcap_tolerance_state_t *st, const void *tlv_ptr, ber_tlv_tag_t tag,
       ber_tlv_tag_t decoded_as, unsigned kind) {
    tcap_decode_report_t *r = st->report;
    const uint8_t *p = (const uint8_t *)tlv_ptr;
    size_t offset;
    size_t i, stored;

    if(p < st->base || p >= st->base + st->size) return; /* Not our buffer */
    offset = (size_t)(p - st->base);

    stored = r->anomaly_count < TCAP_TOLERANCE_MAX_ANOMALIES
                 ? r->anomaly_count : TCAP_TOLERANCE_MAX_ANOMALIES;
    for(i = 0; i < stored; i++) {
        if(r->anomalies[i].offset == offset) {
            r->anomalies[i].kind |= kind;
            if(!(kind & TCAP_ANOMALY_UNKNOWN))
                r->anomalies[i].decoded_as = decoded_as;
            return;
        }
    }
    if(r->anomaly_count < TCAP_TOLERANCE_MAX_ANOMALIES) {
        tcap_anomaly_t *a = &r->anomalies[r->anomaly_count];
        a->offset = offset;
        a->identifier = *p;
        a->tag = tag;
        a->decoded_as = decoded_as;
        a->kind = kind;
    }
    r->anomaly_count++;
}

/* CHOICE hook: unknown tag inside Component. */
static int
on_choice_unknown_tag(void *key, const asn_TYPE_descriptor_t *choice_td,
                      const void *tlv_ptr, ber_tlv_tag_t tag,
                      ber_tlv_tag_t *tag_out) {
    tcap_tolerance_state_t *st = (tcap_tolerance_state_t *)key;
    unsigned number = BER_TAG_VALUE(tag);

    if(choice_td != &asn_DEF_Component) return 0; /* Not ours to judge */

    if(BER_TAG_CLASS(tag) == ASN_TAG_CLASS_CONTEXT && number >= 16
       && component_tag_number(number - 16)) {
        *tag_out = (ber_tlv_tag_t)(((number - 16) << 2) | ASN_TAG_CLASS_CONTEXT);
        record(st, tlv_ptr, tag, *tag_out, TCAP_ANOMALY_TAG_PLUS16);
        return 1;
    }

    record(st, tlv_ptr, tag, tag, TCAP_ANOMALY_UNKNOWN);
    return 0;
}

/* ber_check_tags hook: primitive Component alternative. */
static int
on_tag_form_mismatch(void *key, const asn_TYPE_descriptor_t *td,
                     const void *tlv_ptr, ber_tlv_tag_t tag, int constructed) {
    tcap_tolerance_state_t *st = (tcap_tolerance_state_t *)key;
    unsigned number = BER_TAG_VALUE(tag);

    /* Only primitive where constructed is required, never the reverse. */
    if(constructed || !is_component_type(td)) return 0;
    if(BER_TAG_CLASS(tag) != ASN_TAG_CLASS_CONTEXT) return 0;
    if(!component_tag_number(number)
       && !(number >= 16 && component_tag_number(number - 16)))
        return 0;

    record(st, tlv_ptr, tag,
           (ber_tlv_tag_t)(((number & 0x0F) << 2) | ASN_TAG_CLASS_CONTEXT),
           TCAP_ANOMALY_PRIMITIVE);
    return 1;
}

void
tcap_tolerance_bind(asn_ber_tolerance_t *hooks, tcap_tolerance_state_t *state,
                    const void *buf, size_t size,
                    tcap_decode_report_t *report) {
    memset(state, 0, sizeof(*state));
    state->base = (const uint8_t *)buf;
    state->size = size;
    state->report = report;

    memset(hooks, 0, sizeof(*hooks));
    hooks->choice_unknown_tag = on_choice_unknown_tag;
    hooks->tag_form_mismatch = on_tag_form_mismatch;
    hooks->key = state;
}

tcap_decode_status_e
tcap_decode_ber(const void *buf, size_t size, TCMessage_t **msg,
                tcap_decode_report_t *report) {
    asn_ber_tolerance_t hooks;
    tcap_tolerance_state_t state;
    asn_codec_ctx_t ctx;

    memset(report, 0, sizeof(*report));
    report->status = TCAP_DECODE_FAILED;
    report->rval.code = RC_FAIL;
    if(!msg || *msg || (size && !buf)) return report->status;

    tcap_tolerance_bind(&hooks, &state, buf, size, report);
    memset(&ctx, 0, sizeof(ctx));
    ctx.max_stack_size = ASN__DEFAULT_STACK_MAX;
    ctx.ber_tolerance = &hooks;

    report->rval = ber_decode(&ctx, &asn_DEF_TCMessage, (void **)msg, buf,
                              size);
    if(report->rval.code != RC_OK) {
        ASN_STRUCT_FREE(asn_DEF_TCMessage, *msg);
        *msg = NULL;
        report->status = TCAP_DECODE_FAILED;
    } else {
        report->status = report->anomaly_count ? TCAP_DECODE_TOLERANT
                                               : TCAP_DECODE_STRICT;
    }
    return report->status;
}

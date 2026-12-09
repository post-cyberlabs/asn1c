/*
 * Tests for postlabs/patching/asn1c/ber_tolerance_hook.patch and the TCAP
 * policy in postlabs/tcap_tolerance (issue 1443: component identifier 0xB1).
 * Built and run by run_tests.sh.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <asn_internal.h>
#include <TCMessage.h>
#include <Component.h>
#include <Invoke.h>
#include <ReturnResult.h>
#include <ReturnError.h>
#include <Reject.h>
#include "tcap_tolerance.h"

static int failures;
static int checks;

#define CHECK(cond, ...) do {                                         \
        checks++;                                                     \
        if(!(cond)) {                                                 \
            failures++;                                               \
            fprintf(stderr, "FAIL %s:%d: %s: ", __FILE__, __LINE__, #cond); \
            fprintf(stderr, __VA_ARGS__);                             \
            fputc('\n', stderr);                                      \
        }                                                             \
    } while(0)

/* TCAP part of the issue 1443 frame (frame offsets 0x7A..0xC2), as captured. */
static const uint8_t issue_frame[] = {
    0x62, 0x47, 0x48, 0x04, 0x44, 0x2d, 0xb0, 0xf4, 0x6b, 0x1e, 0x28, 0x1c,
    0x06, 0x07, 0x00, 0x11, 0x86, 0x05, 0x01, 0x01, 0x01, 0xa0, 0x11, 0x60,
    0x0f, 0x80, 0x02, 0x07, 0x80, 0xa1, 0x09, 0x06, 0x07, 0x04, 0x00, 0x00,
    0x01, 0x00, 0x14, 0x03, 0x6c, 0x1f, 0xb1, 0x1d, 0x02, 0x01, 0x00, 0x02,
    0x01, 0x2d, 0x30, 0x15, 0x80, 0x07, 0x91, 0x12, 0x73, 0x99, 0x39, 0x84,
    0x89, 0x81, 0x01, 0x00, 0x82, 0x07, 0x91, 0x25, 0x12, 0x43, 0x27, 0x26,
    0x26};
#define ISSUE_ID_OFFSET 0x2A /* frame offset 0xA4 */

/* RoutingInfoForSM-Arg carried by the Invoke (frame offsets 0xAC..0xC2). */
static const uint8_t issue_param[] = {
    0x30, 0x15, 0x80, 0x07, 0x91, 0x12, 0x73, 0x99, 0x39, 0x84, 0x89, 0x81,
    0x01, 0x00, 0x82, 0x07, 0x91, 0x25, 0x12, 0x43, 0x27, 0x26, 0x26};

static void
issue_with_id(uint8_t id, uint8_t *out) {
    memcpy(out, issue_frame, sizeof(issue_frame));
    out[ISSUE_ID_OFFSET] = id;
}

/* Strict decode: the stock path, no hooks installed. */
static asn_dec_rval_t
plain_decode(const uint8_t *buf, size_t size, TCMessage_t **msg) {
    asn_codec_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.max_stack_size = 30000;
    return ber_decode(&ctx, &asn_DEF_TCMessage, (void **)msg, buf, size);
}

static void
free_msg(TCMessage_t **msg) {
    ASN_STRUCT_FREE(asn_DEF_TCMessage, *msg);
    *msg = NULL;
}

static const Component_t *
first_component(const TCMessage_t *msg) {
    if(!msg || msg->present != TCMessage_PR_begin || !msg->choice.begin)
        return NULL;
    if(!msg->choice.begin->components
       || msg->choice.begin->components->list.count < 1)
        return NULL;
    return msg->choice.begin->components->list.array[0];
}

/* Fields from section 5 of the issue: Invoke 0, local op 45, SRI-SM arg. */
static void
check_issue_invoke(const TCMessage_t *msg, const char *label) {
    const Component_t *c = first_component(msg);
    const Invoke_t *inv;

    CHECK(msg && msg->present == TCMessage_PR_begin, "%s: not a Begin", label);
    if(!msg || msg->present != TCMessage_PR_begin) return;
    CHECK(msg->choice.begin->otid.size == 4
          && memcmp(msg->choice.begin->otid.buf, "\x44\x2d\xb0\xf4", 4) == 0,
          "%s: otid", label);
    CHECK(msg->choice.begin->dialoguePortion != NULL, "%s: dialogue", label);
    CHECK(c && c->present == Component_PR_invoke, "%s: not an Invoke", label);
    if(!c || c->present != Component_PR_invoke) return;
    inv = c->choice.invoke;
    CHECK(inv->invokeID == 0, "%s: invokeID", label);
    CHECK(inv->linkedID == NULL, "%s: linkedID", label);
    CHECK(inv->opCode && inv->opCode->present == MAP_OPERATION_PR_localValue
          && inv->opCode->choice.localValue == 45,
          "%s: opCode", label);
    CHECK(inv->invokeparameter
          && inv->invokeparameter->size == sizeof(issue_param)
          && memcmp(inv->invokeparameter->buf, issue_param,
                    sizeof(issue_param)) == 0,
          "%s: parameter", label);
}

/* DER of a decoded message, for comparing two decodes. */
static size_t
der_of(const TCMessage_t *msg, uint8_t *buf, size_t cap) {
    asn_enc_rval_t er = der_encode_to_buffer(&asn_DEF_TCMessage, msg, buf, cap);
    return er.encoded < 0 ? 0 : (size_t)er.encoded;
}

/* --- Issue frame -------------------------------------------------------- */

static void
test_issue_frame(void) {
    uint8_t buf[sizeof(issue_frame)];
    TCMessage_t *msg = NULL;
    tcap_decode_report_t r;
    asn_dec_rval_t rv;

    /* As captured: the stock decoder rejects it. */
    rv = plain_decode(issue_frame, sizeof(issue_frame), &msg);
    CHECK(rv.code != RC_OK, "plain decode of B1 must fail");
    free_msg(&msg);

    /* Repaired to A1: strict, no anomalies. */
    issue_with_id(0xA1, buf);
    CHECK(tcap_decode_ber(buf, sizeof(buf), &msg, &r) == TCAP_DECODE_STRICT,
          "A1 status %d", r.status);
    CHECK(r.anomaly_count == 0, "A1 anomalies %zu", r.anomaly_count);
    CHECK(r.rval.consumed == sizeof(buf), "A1 consumed %zu", r.rval.consumed);
    check_issue_invoke(msg, "A1");
    free_msg(&msg);

    /* As captured, with the TCAP policy: tolerant, flagged at 0xA4. */
    CHECK(tcap_decode_ber(issue_frame, sizeof(issue_frame), &msg, &r)
              == TCAP_DECODE_TOLERANT, "B1 status %d", r.status);
    CHECK(r.rval.consumed == sizeof(issue_frame), "B1 consumed %zu",
          r.rval.consumed);
    CHECK(r.anomaly_count == 1, "B1 anomalies %zu", r.anomaly_count);
    if(r.anomaly_count == 1) {
        const tcap_anomaly_t *a = &r.anomalies[0];
        CHECK(a->offset == ISSUE_ID_OFFSET, "B1 offset %zu", a->offset);
        CHECK(a->identifier == 0xB1, "B1 identifier %02x", a->identifier);
        CHECK(a->kind == TCAP_ANOMALY_TAG_PLUS16, "B1 kind %u", a->kind);
        CHECK(a->tag == ((17u << 2) | ASN_TAG_CLASS_CONTEXT), "B1 tag");
        CHECK(a->decoded_as == ((1u << 2) | ASN_TAG_CLASS_CONTEXT),
              "B1 decoded_as");
    }
    check_issue_invoke(msg, "B1");
    free_msg(&msg);
}

/* --- Identifier table (section 4.7 of the issue) ------------------------ */

struct table_case {
    uint8_t id;
    tcap_decode_status_e status;
    unsigned kind;
};

static void
test_invoke_identifier_table(void) {
    static const struct table_case cases[] = {
        {0xA1, TCAP_DECODE_STRICT, 0},
        {0xB1, TCAP_DECODE_TOLERANT, TCAP_ANOMALY_TAG_PLUS16},
        {0x81, TCAP_DECODE_TOLERANT, TCAP_ANOMALY_PRIMITIVE},
        {0x91, TCAP_DECODE_TOLERANT,
         TCAP_ANOMALY_TAG_PLUS16 | TCAP_ANOMALY_PRIMITIVE},
        /* Unknown identifiers stay rejected and are reported. */
        {0xB5, TCAP_DECODE_FAILED, TCAP_ANOMALY_UNKNOWN},
        {0xA5, TCAP_DECODE_FAILED, TCAP_ANOMALY_UNKNOWN},
        {0xA0, TCAP_DECODE_FAILED, TCAP_ANOMALY_UNKNOWN},
        {0xD1, TCAP_DECODE_FAILED, TCAP_ANOMALY_UNKNOWN},
        {0xE1, TCAP_DECODE_FAILED, TCAP_ANOMALY_UNKNOWN},
        {0xF1, TCAP_DECODE_FAILED, TCAP_ANOMALY_UNKNOWN},
        {0x61, TCAP_DECODE_FAILED, TCAP_ANOMALY_UNKNOWN},
        {0x30, TCAP_DECODE_FAILED, TCAP_ANOMALY_UNKNOWN},
        {0xC1, TCAP_DECODE_FAILED, TCAP_ANOMALY_UNKNOWN},
    };
    size_t i;

    for(i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        uint8_t buf[sizeof(issue_frame)];
        TCMessage_t *msg = NULL;
        tcap_decode_report_t r;
        char label[32];

        snprintf(label, sizeof(label), "id %02X", cases[i].id);
        issue_with_id(cases[i].id, buf);
        tcap_decode_ber(buf, sizeof(buf), &msg, &r);
        CHECK(r.status == cases[i].status, "%s: status %d", label, r.status);
        if(cases[i].kind == 0) {
            CHECK(r.anomaly_count == 0, "%s: anomalies %zu", label,
                  r.anomaly_count);
        } else {
            CHECK(r.anomaly_count == 1, "%s: anomalies %zu", label,
                  r.anomaly_count);
            if(r.anomaly_count == 1) {
                CHECK(r.anomalies[0].kind == cases[i].kind, "%s: kind %u",
                      label, r.anomalies[0].kind);
                CHECK(r.anomalies[0].offset == ISSUE_ID_OFFSET,
                      "%s: offset %zu", label, r.anomalies[0].offset);
                CHECK(r.anomalies[0].identifier == cases[i].id,
                      "%s: identifier", label);
            }
        }
        if(cases[i].status != TCAP_DECODE_FAILED)
            check_issue_invoke(msg, label);
        else
            CHECK(msg == NULL, "%s: msg left on failure", label);
        free_msg(&msg);
    }
}

/* --- Each Component alternative ----------------------------------------- */

/* Begin { otid 01, components { <id> <body> } } */
static size_t
make_begin(uint8_t id, const uint8_t *body, size_t body_len, uint8_t *out) {
    size_t n = 0;
    size_t comp_len = 2 + body_len;
    out[n++] = 0x62;
    out[n++] = (uint8_t)(3 + 2 + comp_len);
    out[n++] = 0x48; out[n++] = 0x01; out[n++] = 0x01;
    out[n++] = 0x6C;
    out[n++] = (uint8_t)comp_len;
    out[n++] = id;
    out[n++] = (uint8_t)body_len;
    memcpy(out + n, body, body_len);
    return n + body_len;
}

static void
test_all_alternatives(void) {
    static const uint8_t rr_body[] = {0x02, 0x01, 0x05};
    static const uint8_t re_body[] = {0x02, 0x01, 0x05, 0x02, 0x01, 0x22};
    static const uint8_t rj_body[] = {0x02, 0x01, 0x05, 0x80, 0x01, 0x01};
    static const struct {
        unsigned number;
        const uint8_t *body;
        size_t body_len;
        Component_PR present;
    } alts[] = {
        {2, rr_body, sizeof(rr_body), Component_PR_returnResultLast},
        {3, re_body, sizeof(re_body), Component_PR_returnError},
        {4, rj_body, sizeof(rj_body), Component_PR_reject},
        {7, rr_body, sizeof(rr_body), Component_PR_returnResultNotLast},
    };
    size_t i, v;

    for(i = 0; i < sizeof(alts) / sizeof(alts[0]); i++) {
        /* canonical, +16, primitive, both */
        const uint8_t ids[4] = {
            (uint8_t)(0xA0 | alts[i].number),
            (uint8_t)(0xB0 | alts[i].number),
            (uint8_t)(0x80 | alts[i].number),
            (uint8_t)(0x90 | alts[i].number)};
        for(v = 0; v < 4; v++) {
            uint8_t buf[64];
            size_t n = make_begin(ids[v], alts[i].body, alts[i].body_len, buf);
            TCMessage_t *msg = NULL;
            tcap_decode_report_t r;
            const Component_t *c;

            tcap_decode_ber(buf, n, &msg, &r);
            CHECK(r.status == (v == 0 ? TCAP_DECODE_STRICT
                                      : TCAP_DECODE_TOLERANT),
                  "alt %02X: status %d", ids[v], r.status);
            CHECK(r.anomaly_count == (v == 0 ? 0u : 1u),
                  "alt %02X: anomalies %zu", ids[v], r.anomaly_count);
            c = first_component(msg);
            CHECK(c && c->present == alts[i].present, "alt %02X: present %d",
                  ids[v], c ? (int)c->present : -1);
            if(r.anomaly_count == 1)
                CHECK(r.anomalies[0].decoded_as
                          == ((alts[i].number << 2) | ASN_TAG_CLASS_CONTEXT),
                      "alt %02X: decoded_as", ids[v]);
            free_msg(&msg);
        }
    }

    /* 0xB5 and 0xB6 map to [5] and [6], which are not alternatives. */
    for(v = 0x5; v <= 0x6; v++) {
        uint8_t buf[64];
        size_t n = make_begin((uint8_t)(0xB0 | v), rr_body, sizeof(rr_body),
                              buf);
        TCMessage_t *msg = NULL;
        tcap_decode_report_t r;
        CHECK(tcap_decode_ber(buf, n, &msg, &r) == TCAP_DECODE_FAILED,
              "B%zx must fail", v);
        CHECK(r.anomaly_count == 1
                  && r.anomalies[0].kind == TCAP_ANOMALY_UNKNOWN,
              "B%zx must be reported unknown", v);
        free_msg(&msg);
    }
}

/* --- Several components, offsets ---------------------------------------- */

static void
test_multiple_components(void) {
    /* Begin { otid 01, components { A1 {..}, B1 {..}, 81 {..} } } */
    static const uint8_t inv[] = {0x02, 0x01, 0x01, 0x02, 0x01, 0x2d};
    uint8_t msgbuf[64];
    size_t n = 0;
    TCMessage_t *msg = NULL;
    tcap_decode_report_t r;

    msgbuf[n++] = 0x62; msgbuf[n++] = 3 + 2 + 3 * (2 + sizeof(inv));
    msgbuf[n++] = 0x48; msgbuf[n++] = 0x01; msgbuf[n++] = 0x01;
    msgbuf[n++] = 0x6C; msgbuf[n++] = 3 * (2 + sizeof(inv));
    msgbuf[n++] = 0xA1; msgbuf[n++] = sizeof(inv);
    memcpy(msgbuf + n, inv, sizeof(inv)); n += sizeof(inv);
    msgbuf[n++] = 0xB1; msgbuf[n++] = sizeof(inv);           /* offset 15 */
    memcpy(msgbuf + n, inv, sizeof(inv)); n += sizeof(inv);
    msgbuf[n++] = 0x81; msgbuf[n++] = sizeof(inv);           /* offset 23 */
    memcpy(msgbuf + n, inv, sizeof(inv)); n += sizeof(inv);

    CHECK(tcap_decode_ber(msgbuf, n, &msg, &r) == TCAP_DECODE_TOLERANT,
          "multi: status %d", r.status);
    CHECK(r.anomaly_count == 2, "multi: anomalies %zu", r.anomaly_count);
    if(r.anomaly_count == 2) {
        CHECK(r.anomalies[0].offset == 15
                  && r.anomalies[0].kind == TCAP_ANOMALY_TAG_PLUS16,
              "multi: first anomaly %zu/%u", r.anomalies[0].offset,
              r.anomalies[0].kind);
        CHECK(r.anomalies[1].offset == 23
                  && r.anomalies[1].kind == TCAP_ANOMALY_PRIMITIVE,
              "multi: second anomaly %zu/%u", r.anomalies[1].offset,
              r.anomalies[1].kind);
    }
    CHECK(msg && msg->choice.begin->components->list.count == 3,
          "multi: component count");
    free_msg(&msg);
}

/* --- Scope: the policy must not widen anything outside Component -------- */

static void
test_scope(void) {
    uint8_t buf[sizeof(issue_frame)];
    TCMessage_t *msg = NULL;
    tcap_decode_report_t r;
    asn_ber_tolerance_t hooks;
    tcap_tolerance_state_t st;
    asn_codec_ctx_t ctx;
    Invoke_t *inv = NULL;
    asn_dec_rval_t rv;
    /* Invoke on its own, with SEQUENCE sent primitive (0x10, not 0x30). */
    static const uint8_t prim_seq[] = {0x10, 0x06, 0x02, 0x01, 0x00,
                                       0x02, 0x01, 0x2d};

    /* Unknown tag in another CHOICE (MAP-OPERATION): ENUMERATED opcode. */
    issue_with_id(0xA1, buf);
    buf[0x2F] = 0x0A; /* 02 01 2d -> 0a 01 2d */
    CHECK(tcap_decode_ber(buf, sizeof(buf), &msg, &r) == TCAP_DECODE_FAILED,
          "opcode tag must stay strict");
    CHECK(r.anomaly_count == 0, "opcode: not a component anomaly");
    free_msg(&msg);

    /* Unknown tag at TCMessage level (0x63 is not a TCAP message type). */
    issue_with_id(0xA1, buf);
    buf[0] = 0x63;
    CHECK(tcap_decode_ber(buf, sizeof(buf), &msg, &r) == TCAP_DECODE_FAILED,
          "message type must stay strict");
    CHECK(r.anomaly_count == 0, "message type: not a component anomaly");
    free_msg(&msg);

    /* Primitive form somewhere other than a component: dialogue EXTERNAL. */
    issue_with_id(0xA1, buf);
    buf[0x0A] = 0x08; /* 28 1c -> 08 1c */
    CHECK(tcap_decode_ber(buf, sizeof(buf), &msg, &r) == TCAP_DECODE_FAILED,
          "EXTERNAL form must stay strict");
    free_msg(&msg);

    /* Universal SEQUENCE in primitive form, Invoke decoded directly. */
    tcap_tolerance_bind(&hooks, &st, prim_seq, sizeof(prim_seq), &r);
    memset(&r, 0, sizeof(r));
    memset(&ctx, 0, sizeof(ctx));
    ctx.max_stack_size = 30000;
    ctx.ber_tolerance = &hooks;
    rv = ber_decode(&ctx, &asn_DEF_Invoke, (void **)&inv, prim_seq,
                    sizeof(prim_seq));
    CHECK(rv.code != RC_OK, "primitive universal SEQUENCE must stay strict");
    CHECK(r.anomaly_count == 0, "universal SEQUENCE: no anomaly");
    ASN_STRUCT_FREE(asn_DEF_Invoke, inv);

    /* Hooks installed but NULL: same as strict. */
    memset(&hooks, 0, sizeof(hooks));
    issue_with_id(0x81, buf);
    rv = ber_decode(&ctx, &asn_DEF_TCMessage, (void **)&msg, buf, sizeof(buf));
    CHECK(rv.code != RC_OK, "NULL hooks must keep 81 failing");
    free_msg(&msg);
}

/* --- Stock path unchanged ------------------------------------------------ */

static void
test_no_hook_unchanged(void) {
    static const uint8_t ids[] = {0x81, 0x91, 0xB1, 0xB2, 0x87, 0xD1};
    uint8_t buf[sizeof(issue_frame)];
    TCMessage_t *msg = NULL;
    asn_dec_rval_t rv;
    size_t i;

    issue_with_id(0xA1, buf);
    rv = ber_decode(NULL, &asn_DEF_TCMessage, (void **)&msg, buf, sizeof(buf));
    CHECK(rv.code == RC_OK && rv.consumed == sizeof(buf), "A1 without ctx");
    check_issue_invoke(msg, "A1 without ctx");
    free_msg(&msg);

    for(i = 0; i < sizeof(ids); i++) {
        issue_with_id(ids[i], buf);
        rv = ber_decode(NULL, &asn_DEF_TCMessage, (void **)&msg, buf,
                        sizeof(buf));
        CHECK(rv.code != RC_OK, "%02X without ctx must fail", ids[i]);
        free_msg(&msg);
        rv = plain_decode(buf, sizeof(buf), &msg);
        CHECK(rv.code != RC_OK, "%02X with plain ctx must fail", ids[i]);
        free_msg(&msg);
    }
}

/* --- Differential property ------------------------------------------------
 * For any input:
 *   plain OK        => tolerant STRICT, no anomalies, same DER;
 *   tolerant STRICT => plain OK;
 *   tolerant TOLERANT => plain not OK, anomalies > 0, and rewriting each
 *     single-octet anomalous identifier to its canonical A_x form makes the
 *     plain decoder produce the same DER.
 */
static unsigned long prop_runs, prop_tolerant, prop_strict;

static void
check_property(const uint8_t *buf, size_t size, const char *what) {
    static uint8_t der_a[512], der_b[512];
    TCMessage_t *pm = NULL, *tm = NULL;
    tcap_decode_report_t r;
    asn_dec_rval_t prv = plain_decode(buf, size, &pm);
    tcap_decode_status_e st = tcap_decode_ber(buf, size, &tm, &r);

    prop_runs++;
    if(prv.code == RC_OK) {
        size_t a, b;
        prop_strict++;
        CHECK(st == TCAP_DECODE_STRICT && r.anomaly_count == 0,
              "%s: plain OK but tolerant %d/%zu", what, st, r.anomaly_count);
        CHECK(r.rval.consumed == prv.consumed, "%s: consumed differs", what);
        a = der_of(pm, der_a, sizeof(der_a));
        b = der_of(tm, der_b, sizeof(der_b));
        CHECK(a == b && memcmp(der_a, der_b, a) == 0, "%s: DER differs", what);
    } else if(st == TCAP_DECODE_STRICT) {
        CHECK(0, "%s: tolerant STRICT but plain failed", what);
    } else if(st == TCAP_DECODE_TOLERANT) {
        uint8_t fixed[512];
        TCMessage_t *fm = NULL;
        asn_dec_rval_t frv;
        size_t i, stored, single = 1;

        prop_tolerant++;
        CHECK(r.anomaly_count > 0, "%s: TOLERANT without anomalies", what);
        stored = r.anomaly_count < TCAP_TOLERANCE_MAX_ANOMALIES
                     ? r.anomaly_count : TCAP_TOLERANCE_MAX_ANOMALIES;
        if(size <= sizeof(fixed) && stored == r.anomaly_count) {
            memcpy(fixed, buf, size);
            for(i = 0; i < stored; i++) {
                const tcap_anomaly_t *an = &r.anomalies[i];
                CHECK(!(an->kind & TCAP_ANOMALY_UNKNOWN),
                      "%s: decoded past an UNKNOWN component", what);
                if((an->identifier & 0x1F) == 0x1F) single = 0;
                fixed[an->offset] =
                    (uint8_t)(0xA0 | BER_TAG_VALUE(an->decoded_as));
            }
            if(single) {
                size_t a, b;
                frv = plain_decode(fixed, size, &fm);
                CHECK(frv.code == RC_OK, "%s: canonical rewrite fails", what);
                a = der_of(fm, der_a, sizeof(der_a));
                b = der_of(tm, der_b, sizeof(der_b));
                CHECK(a && a == b && memcmp(der_a, der_b, a) == 0,
                      "%s: tolerant result differs from canonical", what);
                free_msg(&fm);
            }
        }
    } else {
        CHECK(tm == NULL, "%s: msg left on failure", what);
    }
    free_msg(&pm);
    free_msg(&tm);
}

/*
 * All 256 values of the issue frame's identifier octet. The Invoke body
 * (invokeID, local code, parameter) is also a valid ReturnError body
 * (invokeID, errorCode, parameter), so [3] decodes as well as [1].
 */
static void
test_identifier_sweep(void) {
    unsigned id;
    for(id = 0; id < 256; id++) {
        uint8_t buf[sizeof(issue_frame)];
        TCMessage_t *msg = NULL;
        tcap_decode_report_t r;
        tcap_decode_status_e expect = TCAP_DECODE_FAILED;
        char label[16];

        if(id == 0xA1 || id == 0xA3) expect = TCAP_DECODE_STRICT;
        if(id == 0x81 || id == 0x91 || id == 0xB1 || id == 0x83 || id == 0x93
           || id == 0xB3)
            expect = TCAP_DECODE_TOLERANT;

        issue_with_id((uint8_t)id, buf);
        snprintf(label, sizeof(label), "sweep %02X", id);
        check_property(buf, sizeof(buf), label);
        tcap_decode_ber(buf, sizeof(buf), &msg, &r);
        CHECK(r.status == expect, "%s: status %d, expected %d", label,
              r.status, expect);
        free_msg(&msg);
    }
}

static void
test_truncation(void) {
    size_t len;
    for(len = 0; len < sizeof(issue_frame); len++) {
        TCMessage_t *msg = NULL;
        tcap_decode_report_t r;
        char label[24];
        snprintf(label, sizeof(label), "prefix %zu", len);
        CHECK(tcap_decode_ber(issue_frame, len, &msg, &r)
                  == TCAP_DECODE_FAILED, "%s must fail", label);
        CHECK(msg == NULL, "%s: msg left", label);
        check_property(issue_frame, len, label);
    }
}

/* xorshift64*, fixed seed: reproducible. */
static uint64_t rng_state = 0x1443144314431443ULL;
static uint64_t
rng(void) {
    rng_state ^= rng_state >> 12;
    rng_state ^= rng_state << 25;
    rng_state ^= rng_state >> 27;
    return rng_state * 0x2545F4914F6CDD1DULL;
}

static void
test_mutation_fuzz(unsigned long iterations) {
    unsigned long i;
    for(i = 0; i < iterations; i++) {
        uint8_t buf[sizeof(issue_frame)];
        unsigned flips = 1 + (unsigned)(rng() % 4), f;
        size_t size = sizeof(buf);
        char label[40];

        issue_with_id((rng() & 1) ? 0xB1 : 0xA1, buf);
        for(f = 0; f < flips; f++) {
            size_t pos;
            /* Bias half the mutations towards the component portion. */
            if(rng() & 1)
                pos = 0x28 + (size_t)(rng() % (sizeof(buf) - 0x28));
            else
                pos = (size_t)(rng() % sizeof(buf));
            switch(rng() % 3) {
            case 0: buf[pos] ^= (uint8_t)(1u << (rng() % 8)); break;
            case 1: buf[pos] = (uint8_t)rng(); break;
            default: {
                static const uint8_t ids[] = {0x81, 0x91, 0xA1, 0xB1, 0xA2,
                                              0xB2, 0x83, 0x94, 0xB7, 0x87};
                buf[pos] = ids[rng() % sizeof(ids)];
            }
            }
        }
        if((rng() % 8) == 0) size = (size_t)(rng() % (sizeof(buf) + 1));
        snprintf(label, sizeof(label), "fuzz #%lu", i);
        check_property(buf, size, label);
    }
}

int
main(int argc, char **argv) {
    unsigned long iterations = 200000;
    if(argc > 1) iterations = strtoul(argv[1], NULL, 10);

    test_issue_frame();
    test_invoke_identifier_table();
    test_all_alternatives();
    test_multiple_components();
    test_scope();
    test_no_hook_unchanged();
    test_identifier_sweep();
    test_truncation();
    test_mutation_fuzz(iterations);

    printf("%d checks, %d failures; property runs %lu "
           "(plain OK %lu, tolerant %lu)\n",
           checks, failures, prop_runs, prop_strict, prop_tolerant);
    return failures ? 1 : 0;
}

# TCAP component identifier tolerance

Decodes TCAP messages whose component identifier was altered, as in issue
1443 (`0xB1` sent in place of `0xA1` Invoke). The result keeps a malformed
marking with the offset of each altered byte, so the message is never
treated as clean.

## Parts

- `postlabs/patching/asn1c/ber_tolerance_hook.patch` adds opt-in hooks to
  the asn1c BER skeletons: `asn_codec_ctx_t.ber_tolerance`, of type
  `asn_ber_tolerance_t` (see `ber_decoder.h`). When it is NULL, which is the
  default, decoding does not change.
- `tcap_tolerance.c/.h` is the TCAP policy for those hooks. Its main
  function is `tcap_decode_ber()`.
- `postlabs/tests/tcap_tolerance/run_tests.sh` holds the tests.

## Behaviour

| Identifier         | Status     | Anomaly kind                |
|--------------------|------------|-----------------------------|
| A1 A2 A3 A4 A7     | `STRICT`   | none                        |
| 81 82 83 84 87     | `TOLERANT` | `PRIMITIVE`                 |
| B1 B2 B3 B4 B7     | `TOLERANT` | `TAG_PLUS16`                |
| 91 92 93 94 97     | `TOLERANT` | `TAG_PLUS16` + `PRIMITIVE`  |
| any other          | `FAILED`   | `UNKNOWN`                   |

- `TOLERANT` means the message decoded only because of the listed
  anomalies. Flag it as malformed.
- `FAILED` with an `UNKNOWN` anomaly means the message cannot be classified.
  Raise it; do not drop it.

The hooks fire only where strict decoding would fail. They act only on the
`Component` CHOICE and its alternatives (`Invoke`, `ReturnResult`,
`ReturnError`, `Reject`). Every other type stays strict.

Not covered: tags that use the long form without need, such as `9F 00` for
`[0]` (the Enea "extended tag" bypass). asn1c already decodes these without
any flag. Flagging them needs a separate check.

## Use

Apply the patch to the skeletons that `postlabs/asn1c` copies into the
generated code. Then regenerate, and compile `tcap_tolerance.c` with the
generated sources:

```sh
postlabs/build_asn1c.sh
patch -p2 -d postlabs/.asn1c-install/share/asn1c \
    < postlabs/patching/asn1c/ber_tolerance_hook.patch
postlabs/generate_asn1.sh
```

Running `build_asn1c.sh` again reinstalls the stock skeletons, so apply the
patch again afterwards.

```c
TCMessage_t *msg = NULL;
tcap_decode_report_t report;

switch(tcap_decode_ber(buf, len, &msg, &report)) {
case TCAP_DECODE_STRICT:   /* valid */ break;
case TCAP_DECODE_TOLERANT: /* decoded, flag report.anomalies[] */ break;
case TCAP_DECODE_FAILED:   /* not classifiable */ break;
}
ASN_STRUCT_FREE(asn_DEF_TCMessage, msg);
```

To decode another PDU type that contains a `ComponentPortion`, use
`tcap_tolerance_bind()`.

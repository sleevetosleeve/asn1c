/*
 * Minimal deterministic reproducer for the -fno-ctx-members shared-arena
 * stale-frame bug seen as tests-skeletons decode assertion failures
 * (check-CER, check-BER-expected-tag, check-XER-octstr-pdu family).
 *
 * Scenario (one type, two decodes back-to-back, the second facing
 * pre-existing arena content):
 *   1. Fresh decode of a constructed-indefinite OCTET STRING through the
 *      type-descriptor function pointer with ctx=0 -- exactly what
 *      check-CER.c does:
 *        asn_DEF_OCTET_STRING.op->ber_decoder(NULL, td, &st, buf, size, 1)
 *      This exercises the link-time fallback arena in tests/no-ctx-wrap.c
 *      (the compile-time compat layer cannot intercept op->ber_decoder).
 *   2. The decoded struct is freed the way the tests free it:
 *      asn_DEF_OCTET_STRING.op->free_struct(td, st, ASFM_FREE_EVERYTHING).
 *      free_struct frees the struct memory but does NOT release its frame
 *      in the shared arena (asn_struct_external_ctx_t), which is keyed by
 *      (struct address, type key).
 *   3. A second fresh decode of the same type.  With glibc malloc (no ASan),
 *      the tcache hands back the just-freed address, so asn_ext_ctx_get()
 *      returns the stale frame and the "fresh" decode resumes in the middle
 *      of the previous one (phase > 0, ctx->ptr pointing at freed decode
 *      stack memory) instead of starting clean.
 *
 * Expected (default mode, embedded _asn_ctx): both decodes return RC_OK and
 * consume all 7 bytes.  Actual under -fno-ctx-members without ASan: the
 * second decode returns a wrong result (non-RC_OK, or RC_OK consuming 0).
 * With ASan the freed address is quarantined, the second struct lands at a
 * different address, no collision occurs and this program passes -- which is
 * why CI (ASan always on) is green while non-ASan local runs fail.
 *
 * Build & run (mirror of the workflow's tests-skeletons link; no compat
 * header, only the --wrap fallback arena):
 *   cc -g -O0 -DHAVE_CONFIG_H -I<builddir> -I<skeletons> \
 *      -DASN1C_NO_CTX_MEMBERS repro.c tests/no-ctx-wrap.o \
 *      -Wl,--wrap=asn_get_struct_ctx -Wl,--wrap=asn_get_struct_ctx_stack \
 *      skeletons/.libs/libasn1cskeletons.a -lm
 */
#include <stdio.h>
#include <stdlib.h>
#include <OCTET_STRING.h>

/* Constructed-indefinite explicit OCTET STRING: 24 80 04 01 'Z' 00 00
 * (the "explicit indefinite OCTET STRING" case from check-CER.c). */
static const unsigned char octets[] = {0x24, 0x80, 0x04, 0x01, 'Z', 0x00, 0x00};

static int decode_round(const char *tag) {
    void *st = 0;
    asn_dec_rval_t r = asn_DEF_OCTET_STRING.op->ber_decoder(
        NULL, &asn_DEF_OCTET_STRING, &st, octets, sizeof(octets), 1);
    size_t got_size = st ? (size_t)((OCTET_STRING_t *)st)->size : 0;
    int got_byte = got_size ? ((OCTET_STRING_t *)st)->buf[0] : -1;
    printf("%-8s: code=%d consumed=%zu st=%p", tag, (int)r.code,
           (size_t)r.consumed, st);
    if(st) printf(" size=%zu buf[0]=%c", got_size, got_byte);
    printf("\n");
    /* Free the way the tests do; capture values first (no post-free reads). */
    if(st) {
        asn_DEF_OCTET_STRING.op->free_struct(
            &asn_DEF_OCTET_STRING, st, ASFM_FREE_EVERYTHING);
    }
    if(r.code != RC_OK || r.consumed != sizeof(octets) || !st
       || got_size != 1 || got_byte != 'Z') {
        printf("REPRODUCED (%s): fresh decode returned stale arena state "
               "(code=%d consumed=%zu, expected RC_OK=%d consumed=%zu)\n",
               tag, (int)r.code, (size_t)r.consumed, (int)RC_OK,
               (size_t)sizeof(octets));
        return 1;
    }
    return 0;
}

int main(void) {
    int bad = 0;
    bad |= decode_round("decode1");
    /* Second fresh decode of the same type: its struct very likely lands
     * on the just-freed address, reusing the stale arena frame. */
    bad |= decode_round("decode2");
    if(!bad) printf("OK: no stale-arena collision observed\n");
    return bad;
}

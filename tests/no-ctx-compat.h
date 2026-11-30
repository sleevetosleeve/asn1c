#ifndef ASN1C_NOCTX_COMPAT_H
#define ASN1C_NOCTX_COMPAT_H
/*
 * Shared compatibility layer for running the existing test programs against
 * code generated with -fno-ctx-members (issue #15).
 *
 * The test sources stay unchanged.  In a no-ctx test run the harness compiles
 * each test program with -DASN1C_NOCTX_COMPAT -DASN1C_NO_CTX_MEMBERS
 * -include <this header> (see tests/no-ctx-cc).  Every plain decode entry
 * point (ber_decode, cer_decode, xer_decode, ..., asn_decode,
 * uper/aper_decode_complete) is then mapped onto a wrapper that calls the
 * very same entry point, but with a stack codec context carrying one shared
 * process-wide asn_struct_external_ctx_t arena.  This is exactly what the
 * *_decode_ctx() entry points do internally (they copy the codec context,
 * set ext_struct_ctx, and call the plain decoder), except that calling the
 * plain entry point directly keeps its exact observable contract (argument
 * checks, errno), and it also covers cer_decode and the *_decode_complete
 * entry points, which have no _ctx form.  ASN_STRUCT_FREE/RESET gain the
 * _CTX forms so the arena frames are released.  A fresh decode into a NULL
 * target resets the arena first; a resume (target already allocated) reuses
 * it across RC_WMORE calls.
 *
 * The header is inert unless ASN1C_NOCTX_COMPAT is defined and the ASN.1
 * application headers are reachable, so it is safe to force-include in any
 * translation unit.  Each codec section is guarded individually because
 * test projects may disable codecs (-no-gen-UPER etc.).
 */
#if defined(ASN1C_NOCTX_COMPAT) && defined(__has_include)
#if __has_include(<asn_application.h>)
#include <asn_application.h>
#include <asn_internal.h>
#include <constr_TYPE.h>
#include <string.h>

/* One arena shared by every TU that activates this header (weak symbol). */
#if defined(__GNUC__) || defined(__clang__)
__attribute__((weak)) asn_struct_external_ctx_t asn1c_noctx_test_ext;
/* Link-time fallback flag (strong definition in no-ctx-wrap.o): when a test
 * binary links no-ctx-wrap.o with -Wl,--wrap=asn_get_struct_ctx, the
 * constructor below arms the default-arena fallback so that type-specific
 * decoder calls with a NULL codec ctx (ANY_decode_ber(0, ...),
 * td->op->ber_decoder(0, ...), ...) also get the shared arena.  Binaries
 * compiled without this header (e.g. check-610.-fno-ctx-members.c) leave it
 * disarmed, so plain entry points keep failing with RC_FAIL there. */
extern int asn1c_noctx_wrap_fallback;
__attribute__((weak)) int asn1c_noctx_wrap_fallback;
__attribute__((constructor)) static void
noctx_arm_wrap_fallback(void) {
    if(&asn1c_noctx_wrap_fallback)
        asn1c_noctx_wrap_fallback = 1;
}
#else
asn_struct_external_ctx_t asn1c_noctx_test_ext;
#endif
#define NOCTX_EXT (&asn1c_noctx_test_ext)

/* Reset before a fresh decode (NULL target); keep the arena across resumes. */
#define NOCTX_FRESH(p) do { if((p) && *(p) == 0) asn_struct_external_ctx_reset(NOCTX_EXT); } while(0)

/* Stack codec context carrying the shared arena (mirrors what the
 * *_decode_ctx() entry points do with their stack copy). */
static inline asn_codec_ctx_t
noctx_codec_ctx(const asn_codec_ctx_t *opt) {
    asn_codec_ctx_t c;
    if(opt) {
        c = *opt;
    } else {
        memset(&c, 0, sizeof(c));
        c.max_stack_size = ASN__DEFAULT_STACK_MAX;
    }
    if(!c.ext_struct_ctx)
        c.ext_struct_ctx = NOCTX_EXT;
    return c;
}

#if __has_include(<ber_decoder.h>)
#include <ber_decoder.h>
static inline asn_dec_rval_t
noctx_ber(const asn_codec_ctx_t *o, const asn_TYPE_descriptor_t *t, void **p,
          const void *b, size_t s) {
    asn_codec_ctx_t c = noctx_codec_ctx(o);
    NOCTX_FRESH(p);
    return ber_decode(&c, t, p, b, s);
}
#define ber_decode(...) noctx_ber(__VA_ARGS__)
#endif

#if __has_include(<cer_decoder.h>)
#include <cer_decoder.h>
static inline asn_dec_rval_t
noctx_cer(const asn_codec_ctx_t *o, const asn_TYPE_descriptor_t *t, void **p,
          const void *b, size_t s) {
    asn_codec_ctx_t c = noctx_codec_ctx(o);
    NOCTX_FRESH(p);
    return cer_decode(&c, t, p, b, s);
}
#define cer_decode(...) noctx_cer(__VA_ARGS__)
#endif

#if __has_include(<xer_decoder.h>)
#include <xer_decoder.h>
static inline asn_dec_rval_t
noctx_xer(const asn_codec_ctx_t *o, const asn_TYPE_descriptor_t *t, void **p,
          const void *b, size_t s) {
    asn_codec_ctx_t c = noctx_codec_ctx(o);
    NOCTX_FRESH(p);
    return xer_decode(&c, t, p, b, s);
}
#define xer_decode(...) noctx_xer(__VA_ARGS__)
#endif

#if __has_include(<jer_decoder.h>)
#include <jer_decoder.h>
static inline asn_dec_rval_t
noctx_jer(const asn_codec_ctx_t *o, const asn_TYPE_descriptor_t *t, void **p,
          const void *b, size_t s) {
    asn_codec_ctx_t c = noctx_codec_ctx(o);
    NOCTX_FRESH(p);
    return jer_decode(&c, t, p, b, s);
}
#define jer_decode(...) noctx_jer(__VA_ARGS__)
#endif

#if __has_include(<oer_decoder.h>)
#include <oer_decoder.h>
static inline asn_dec_rval_t
noctx_oer(const asn_codec_ctx_t *o, const asn_TYPE_descriptor_t *t, void **p,
          const void *b, size_t s) {
    asn_codec_ctx_t c = noctx_codec_ctx(o);
    NOCTX_FRESH(p);
    return oer_decode(&c, t, p, b, s);
}
#define oer_decode(...) noctx_oer(__VA_ARGS__)
#endif

#if __has_include(<cbor_decoder.h>)
#include <cbor_decoder.h>
static inline asn_dec_rval_t
noctx_cbor(const asn_codec_ctx_t *o, const asn_TYPE_descriptor_t *t, void **p,
           const void *b, size_t s) {
    asn_codec_ctx_t c = noctx_codec_ctx(o);
    NOCTX_FRESH(p);
    return cbor_decode(&c, t, p, b, s);
}
#define cbor_decode(...) noctx_cbor(__VA_ARGS__)
#endif

static inline asn_dec_rval_t
noctx_asn(const asn_codec_ctx_t *o, enum asn_transfer_syntax syn,
          const asn_TYPE_descriptor_t *t, void **p, const void *b, size_t s) {
    asn_codec_ctx_t c = noctx_codec_ctx(o);
    NOCTX_FRESH(p);
    return asn_decode(&c, syn, t, p, b, s);
}
#define asn_decode(...) noctx_asn(__VA_ARGS__)

#if __has_include(<uper_decoder.h>)
#include <uper_decoder.h>
static inline asn_dec_rval_t
noctx_uper(const asn_codec_ctx_t *o, const asn_TYPE_descriptor_t *t, void **p,
           const void *b, size_t s, int sk, int un) {
    asn_codec_ctx_t c = noctx_codec_ctx(o);
    NOCTX_FRESH(p);
    return uper_decode(&c, t, p, b, s, sk, un);
}
#define uper_decode(...) noctx_uper(__VA_ARGS__)
static inline asn_dec_rval_t
noctx_uper_complete(const asn_codec_ctx_t *o, const asn_TYPE_descriptor_t *t,
                    void **p, const void *b, size_t s) {
    asn_codec_ctx_t c = noctx_codec_ctx(o);
    NOCTX_FRESH(p);
    return uper_decode_complete(&c, t, p, b, s);
}
#define uper_decode_complete(...) noctx_uper_complete(__VA_ARGS__)
#endif

#if __has_include(<aper_decoder.h>)
#include <aper_decoder.h>
static inline asn_dec_rval_t
noctx_aper(const asn_codec_ctx_t *o, const asn_TYPE_descriptor_t *t, void **p,
           const void *b, size_t s, int sk, int un) {
    asn_codec_ctx_t c = noctx_codec_ctx(o);
    NOCTX_FRESH(p);
    return aper_decode(&c, t, p, b, s, sk, un);
}
#define aper_decode(...) noctx_aper(__VA_ARGS__)
static inline asn_dec_rval_t
noctx_aper_complete(const asn_codec_ctx_t *o, const asn_TYPE_descriptor_t *t,
                    void **p, const void *b, size_t s) {
    asn_codec_ctx_t c = noctx_codec_ctx(o);
    NOCTX_FRESH(p);
    return aper_decode_complete(&c, t, p, b, s);
}
#define aper_decode_complete(...) noctx_aper_complete(__VA_ARGS__)
#endif

#undef ASN_STRUCT_FREE
#undef ASN_STRUCT_RESET
#define ASN_STRUCT_FREE(asn_DEF, ptr)  ASN_STRUCT_FREE_CTX(asn_DEF, ptr, NOCTX_EXT)
#define ASN_STRUCT_RESET(asn_DEF, ptr) ASN_STRUCT_RESET_CTX(asn_DEF, ptr, NOCTX_EXT)

#endif /* __has_include(<asn_application.h>) */
#endif /* ASN1C_NOCTX_COMPAT */
#endif /* ASN1C_NOCTX_COMPAT_H */

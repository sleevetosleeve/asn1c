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
#else
asn_struct_external_ctx_t asn1c_noctx_test_ext;
#endif
#define NOCTX_EXT (&asn1c_noctx_test_ext)

/* Fresh-vs-resume tracking.  In default mode a fresh decode into reused
 * caller-provided storage works because the caller's memset zeroes the embedded
 * _asn_ctx; the external arena is keyed by the struct address instead, so the
 * harness must reset it itself.  A decode into a non-NULL target is a resume
 * only when it continues the pending RC_WMORE of the same target; anything
 * else is fresh and resets the arena. */
static void *noctx_wmore_st;
static const void *noctx_wmore_key;

#define NOCTX_FRESH(p, t) do {                                              \
    if((p) && *(p) == 0) {                                                  \
        asn_struct_external_ctx_reset(NOCTX_EXT);                           \
    } else if((p) && *(p)) {                                                \
        if(!((t) && (t)->specifics && *(p) == noctx_wmore_st                \
             && (t)->specifics == noctx_wmore_key))                         \
            asn_struct_external_ctx_reset(NOCTX_EXT);                       \
    }                                                                       \
} while(0)

#define NOCTX_MARK(p, t, r) do {                                            \
    if((r).code == RC_WMORE && (p) && *(p) && (t) && (t)->specifics) {      \
        noctx_wmore_st = *(p);                                              \
        noctx_wmore_key = (t)->specifics;                                   \
    } else {                                                                \
        noctx_wmore_st = 0;                                                 \
        noctx_wmore_key = 0;                                                \
    }                                                                       \
} while(0)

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
    NOCTX_FRESH(p, t);
    asn_dec_rval_t r = ber_decode(&c, t, p, b, s);
    NOCTX_MARK(p, t, r);
    return r;
}
#define ber_decode(...) noctx_ber(__VA_ARGS__)
#endif

#if __has_include(<cer_decoder.h>)
#include <cer_decoder.h>
static inline asn_dec_rval_t
noctx_cer(const asn_codec_ctx_t *o, const asn_TYPE_descriptor_t *t, void **p,
          const void *b, size_t s) {
    asn_codec_ctx_t c = noctx_codec_ctx(o);
    NOCTX_FRESH(p, t);
    asn_dec_rval_t r = cer_decode(&c, t, p, b, s);
    NOCTX_MARK(p, t, r);
    return r;
}
#define cer_decode(...) noctx_cer(__VA_ARGS__)
#endif

#if __has_include(<xer_decoder.h>)
#include <xer_decoder.h>
static inline asn_dec_rval_t
noctx_xer(const asn_codec_ctx_t *o, const asn_TYPE_descriptor_t *t, void **p,
          const void *b, size_t s) {
    asn_codec_ctx_t c = noctx_codec_ctx(o);
    NOCTX_FRESH(p, t);
    asn_dec_rval_t r = xer_decode(&c, t, p, b, s);
    NOCTX_MARK(p, t, r);
    return r;
}
#define xer_decode(...) noctx_xer(__VA_ARGS__)
#endif

#if __has_include(<jer_decoder.h>)
#include <jer_decoder.h>
static inline asn_dec_rval_t
noctx_jer(const asn_codec_ctx_t *o, const asn_TYPE_descriptor_t *t, void **p,
          const void *b, size_t s) {
    asn_codec_ctx_t c = noctx_codec_ctx(o);
    NOCTX_FRESH(p, t);
    asn_dec_rval_t r = jer_decode(&c, t, p, b, s);
    NOCTX_MARK(p, t, r);
    return r;
}
#define jer_decode(...) noctx_jer(__VA_ARGS__)
#endif

#if __has_include(<oer_decoder.h>)
#include <oer_decoder.h>
static inline asn_dec_rval_t
noctx_oer(const asn_codec_ctx_t *o, const asn_TYPE_descriptor_t *t, void **p,
          const void *b, size_t s) {
    asn_codec_ctx_t c = noctx_codec_ctx(o);
    NOCTX_FRESH(p, t);
    asn_dec_rval_t r = oer_decode(&c, t, p, b, s);
    NOCTX_MARK(p, t, r);
    return r;
}
#define oer_decode(...) noctx_oer(__VA_ARGS__)
#endif

#if __has_include(<cbor_decoder.h>)
#include <cbor_decoder.h>
static inline asn_dec_rval_t
noctx_cbor(const asn_codec_ctx_t *o, const asn_TYPE_descriptor_t *t, void **p,
           const void *b, size_t s) {
    asn_codec_ctx_t c = noctx_codec_ctx(o);
    NOCTX_FRESH(p, t);
    asn_dec_rval_t r = cbor_decode(&c, t, p, b, s);
    NOCTX_MARK(p, t, r);
    return r;
}
#define cbor_decode(...) noctx_cbor(__VA_ARGS__)
#endif

static inline asn_dec_rval_t
noctx_asn(const asn_codec_ctx_t *o, enum asn_transfer_syntax syn,
          const asn_TYPE_descriptor_t *t, void **p, const void *b, size_t s) {
    asn_codec_ctx_t c = noctx_codec_ctx(o);
    NOCTX_FRESH(p, t);
    asn_dec_rval_t r = asn_decode(&c, syn, t, p, b, s);
    NOCTX_MARK(p, t, r);
    return r;
}
#define asn_decode(...) noctx_asn(__VA_ARGS__)

#if __has_include(<uper_decoder.h>)
#include <uper_decoder.h>
static inline asn_dec_rval_t
noctx_uper(const asn_codec_ctx_t *o, const asn_TYPE_descriptor_t *t, void **p,
           const void *b, size_t s, int sk, int un) {
    asn_codec_ctx_t c = noctx_codec_ctx(o);
    NOCTX_FRESH(p, t);
    asn_dec_rval_t r = uper_decode(&c, t, p, b, s, sk, un);
    NOCTX_MARK(p, t, r);
    return r;
}
#define uper_decode(...) noctx_uper(__VA_ARGS__)
static inline asn_dec_rval_t
noctx_uper_complete(const asn_codec_ctx_t *o, const asn_TYPE_descriptor_t *t,
                    void **p, const void *b, size_t s) {
    asn_codec_ctx_t c = noctx_codec_ctx(o);
    NOCTX_FRESH(p, t);
    asn_dec_rval_t r = uper_decode_complete(&c, t, p, b, s);
    NOCTX_MARK(p, t, r);
    return r;
}
#define uper_decode_complete(...) noctx_uper_complete(__VA_ARGS__)
#endif

#if __has_include(<aper_decoder.h>)
#include <aper_decoder.h>
static inline asn_dec_rval_t
noctx_aper(const asn_codec_ctx_t *o, const asn_TYPE_descriptor_t *t, void **p,
           const void *b, size_t s, int sk, int un) {
    asn_codec_ctx_t c = noctx_codec_ctx(o);
    NOCTX_FRESH(p, t);
    asn_dec_rval_t r = aper_decode(&c, t, p, b, s, sk, un);
    NOCTX_MARK(p, t, r);
    return r;
}
#define aper_decode(...) noctx_aper(__VA_ARGS__)
static inline asn_dec_rval_t
noctx_aper_complete(const asn_codec_ctx_t *o, const asn_TYPE_descriptor_t *t,
                    void **p, const void *b, size_t s) {
    asn_codec_ctx_t c = noctx_codec_ctx(o);
    NOCTX_FRESH(p, t);
    asn_dec_rval_t r = aper_decode_complete(&c, t, p, b, s);
    NOCTX_MARK(p, t, r);
    return r;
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

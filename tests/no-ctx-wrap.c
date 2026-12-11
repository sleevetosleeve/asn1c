/*
 * Link-time wrappers for -fno-ctx-members test runs (issue #15).
 *
 * Two kinds of calls escape the compile-time compatibility layer
 * (tests/no-ctx-compat.h) and are intercepted here with -Wl,--wrap=<symbol>:
 *
 *  1. asn_get_struct_ctx() / asn_get_struct_ctx_stack(): every decoder
 *     resolves its per-structure parsing context through these.  When the
 *     generated code uses the ASN_CTX_OFFSET_EXTERNAL sentinel and the
 *     caller passed no arena (e.g. a type-specific entry point called with
 *     ctx=0, such as ANY_decode_ber(0, ...) or td->op->ber_decoder(0, ...)),
 *     the real function returns 0 and the decoder fails with RC_FAIL.
 *     The wrappers substitute the shared test arena in exactly those cases.
 *
 *  2. Type-specific OCTET STRING XER/JER decoders taken as function
 *     pointers and called with ctx=0 by some tests-skeletons tests.
 *
 * All wrappers are inert unless asn1c_noctx_wrap_fallback is set.  It is a
 * weak symbol defaulting to 1 in this object, so linking no-ctx-wrap.o arms
 * the fallback; the -fno-ctx-members contract tests are compiled with
 * -include tests/no-ctx-disarm.h (strong definition 0) and keep observing
 * plain entry points failing with RC_FAIL.  The __real_* references are
 * weak, so this object also links cleanly into binaries built with some
 * codecs disabled (-no-gen-XER etc.), where the wrapped symbols do not
 * exist.
 *
 * Build (see c-cpp-no-ctx-members.yml):
 *   cc -c tests/no-ctx-wrap.c -o tests/no-ctx-wrap.o \
 *       -I skeletons -DASN1C_NO_CTX_MEMBERS
 * and link tests with:
 *   tests/no-ctx-wrap.o -Wl,--wrap=<each symbol below>
 */
#include <string.h>
#include <asn_application.h>
#include <asn_internal.h>
#include <xer_decoder.h>
#include <jer_decoder.h>
#include <constr_TYPE.h>

/* The shared arena (also defined weak in no-ctx-compat.h; the strong
 * definition here wins if both are linked). */
asn_struct_external_ctx_t asn1c_noctx_test_ext;

#if defined(__GNUC__) || defined(__clang__)
#define NOCTX_WEAK __attribute__((weak))
#else
#define NOCTX_WEAK
#endif

/* Weak default ON: whenever no-ctx-wrap.o is linked, the wrappers below are
 * armed.  The -fno-ctx-members contract tests (check-610.-fno-ctx-members.c,
 * check-ext-ctx.c) are compiled with -include no-ctx-disarm.h, whose strong
 * definition of this flag wins and keeps their plain-entry-point RC_FAIL
 * behavior. */
NOCTX_WEAK int asn1c_noctx_wrap_fallback = 1;

static asn_codec_ctx_t
noctx_arena_ctx(const asn_codec_ctx_t *opt) {
    asn_codec_ctx_t c;
    if(opt) {
        c = *opt;
    } else {
        memset(&c, 0, sizeof(c));
        c.max_stack_size = ASN__DEFAULT_STACK_MAX;
    }
    c.ext_struct_ctx = &asn1c_noctx_test_ext;
    return c;
}

/* Returns 1 when the caller supplied no arena of its own, i.e. this call
 * must be served from the shared fallback arena (top-level test call).
 * Internal skeleton-to-skeleton calls pass the arena-bearing ctx down. */
static int
noctx_needs_arena(const asn_codec_ctx_t *opt) {
    return asn1c_noctx_wrap_fallback && (!opt || !opt->ext_struct_ctx);
}

NOCTX_WEAK extern asn_struct_ctx_t *__real_asn_get_struct_ctx(const asn_codec_ctx_t *, void *, unsigned, const void *);
NOCTX_WEAK extern asn_struct_ctx_t *__real_asn_get_struct_ctx_stack(const asn_codec_ctx_t *, void *, unsigned, const void *);
NOCTX_WEAK extern asn_struct_ctx_t *__real_asn_get_struct_ctx_fresh(const asn_codec_ctx_t *, void *, unsigned, const void *);
NOCTX_WEAK extern asn_struct_ctx_t *__real_asn_get_struct_ctx_stack_fresh(const asn_codec_ctx_t *, void *, unsigned, const void *);
NOCTX_WEAK extern asn_struct_ctx_t *__real_asn_get_struct_ctx_borrowed_static(const asn_codec_ctx_t *, void *, unsigned, const void *);
NOCTX_WEAK extern asn_struct_ctx_t *__real_asn_get_struct_ctx_borrowed_static_fresh(const asn_codec_ctx_t *, void *, unsigned, const void *);
NOCTX_WEAK extern void __real_asn_struct_ctx_forget_range(const asn_codec_ctx_t *, void *, size_t);

asn_struct_ctx_t *
__wrap_asn_get_struct_ctx(const asn_codec_ctx_t *o, void *st, unsigned ctx_offset,
                          const void *type_key) {
    if(noctx_needs_arena(o) && ctx_offset == ASN_CTX_OFFSET_EXTERNAL && st) {
        asn_codec_ctx_t c = noctx_arena_ctx(o);
        return __real_asn_get_struct_ctx(&c, st, ctx_offset, type_key);
    }
    return __real_asn_get_struct_ctx(o, st, ctx_offset, type_key);
}

asn_struct_ctx_t *
__wrap_asn_get_struct_ctx_stack(const asn_codec_ctx_t *o, void *st, unsigned ctx_offset,
                                const void *type_key) {
    if(noctx_needs_arena(o) && ctx_offset == ASN_CTX_OFFSET_EXTERNAL && st) {
        asn_codec_ctx_t c = noctx_arena_ctx(o);
        return __real_asn_get_struct_ctx_stack(&c, st, ctx_offset, type_key);
    }
    return __real_asn_get_struct_ctx_stack(o, st, ctx_offset, type_key);
}

/*
 * Fresh-structure variants (see no-ctx-compat.h / constr_TYPE.h): the
 * decoder allocated st at the start of this call, so a stale frame left in
 * the shared arena by an earlier decode of a struct freed at this address
 * is released instead of resumed.  The substitution mirrors the plain
 * wrappers: ctx-less calls are served from the shared fallback arena.
 */
asn_struct_ctx_t *
__wrap_asn_get_struct_ctx_fresh(const asn_codec_ctx_t *o, void *st,
                                unsigned ctx_offset, const void *type_key) {
    if(noctx_needs_arena(o) && ctx_offset == ASN_CTX_OFFSET_EXTERNAL && st) {
        asn_codec_ctx_t c = noctx_arena_ctx(o);
        return __real_asn_get_struct_ctx_fresh(&c, st, ctx_offset, type_key);
    }
    return __real_asn_get_struct_ctx_fresh(o, st, ctx_offset, type_key);
}

asn_struct_ctx_t *
__wrap_asn_get_struct_ctx_borrowed_static(const asn_codec_ctx_t *o, void *st,
                                unsigned ctx_offset, const void *type_key) {
    if(noctx_needs_arena(o) && ctx_offset == ASN_CTX_OFFSET_EXTERNAL && st) {
        asn_codec_ctx_t c = noctx_arena_ctx(o);
        return __real_asn_get_struct_ctx_borrowed_static(&c, st, ctx_offset,
                                                         type_key);
    }
    return __real_asn_get_struct_ctx_borrowed_static(o, st, ctx_offset,
                                                    type_key);
}

asn_struct_ctx_t *
__wrap_asn_get_struct_ctx_borrowed_static_fresh(const asn_codec_ctx_t *o, void *st,
                                unsigned ctx_offset, const void *type_key) {
    if(noctx_needs_arena(o) && ctx_offset == ASN_CTX_OFFSET_EXTERNAL && st) {
        asn_codec_ctx_t c = noctx_arena_ctx(o);
        return __real_asn_get_struct_ctx_borrowed_static_fresh(&c, st,
                                                               ctx_offset,
                                                               type_key);
    }
    return __real_asn_get_struct_ctx_borrowed_static_fresh(o, st, ctx_offset,
                                                           type_key);
}

asn_struct_ctx_t *
__wrap_asn_get_struct_ctx_stack_fresh(const asn_codec_ctx_t *o, void *st,
                                      unsigned ctx_offset, const void *type_key) {
    if(noctx_needs_arena(o) && ctx_offset == ASN_CTX_OFFSET_EXTERNAL && st) {
        asn_codec_ctx_t c = noctx_arena_ctx(o);
        return __real_asn_get_struct_ctx_stack_fresh(&c, st, ctx_offset,
                                                    type_key);
    }
    return __real_asn_get_struct_ctx_stack_fresh(o, st, ctx_offset, type_key);
}

/*
 * Range forget after a fresh container allocation (see constr_TYPE.h): the
 * substitution mirrors the ctx getters so ctx-less top-level calls release
 * the stale member frames from the shared fallback arena as well.
 */
void
__wrap_asn_struct_ctx_forget_range(const asn_codec_ctx_t *o, void *st,
                                   size_t struct_size) {
    if(noctx_needs_arena(o) && st) {
        asn_codec_ctx_t c = noctx_arena_ctx(o);
        __real_asn_struct_ctx_forget_range(&c, st, struct_size);
        return;
    }
    __real_asn_struct_ctx_forget_range(o, st, struct_size);
}

/* Fresh-vs-resume tracking (mirrors no-ctx-compat.h): a decode into a
 * non-NULL target is a resume only when it continues the pending RC_WMORE of
 * the same target; anything else is a fresh decode and resets the arena (in
 * default mode the caller's memset zeroes the embedded _asn_ctx). */
static void *noctx_wrap_wmore_st;
static const void *noctx_wrap_wmore_key;

#define NOCTX_WRAP_FRESH(p, t) \
    do { \
        if((p) && *(p) == 0) { \
            asn_struct_external_ctx_reset(&asn1c_noctx_test_ext); \
        } else if((p) && *(p)) { \
            if(!((t) && (t)->specifics && *(p) == noctx_wrap_wmore_st \
                 && (t)->specifics == noctx_wrap_wmore_key)) \
                asn_struct_external_ctx_reset(&asn1c_noctx_test_ext); \
        } \
    } while(0)

#define NOCTX_WRAP_MARK(p, t, r) \
    do { \
        if((r).code == RC_WMORE && (p) && *(p) && (t) && (t)->specifics) { \
            noctx_wrap_wmore_st = *(p); \
            noctx_wrap_wmore_key = (t)->specifics; \
        } else { \
            noctx_wrap_wmore_st = 0; \
            noctx_wrap_wmore_key = 0; \
        } \
    } while(0)

NOCTX_WEAK extern asn_struct_ctx_t *__real_asn_get_struct_ctx(const asn_codec_ctx_t *, void *, unsigned, const void *);
NOCTX_WEAK extern asn_struct_ctx_t *__real_asn_get_struct_ctx_stack(const asn_codec_ctx_t *, void *, unsigned, const void *);
NOCTX_WEAK extern asn_dec_rval_t __real_ANY_decode_jer(const asn_codec_ctx_t *, const asn_TYPE_descriptor_t *, const asn_jer_constraints_t *, void **, const void *, size_t);
NOCTX_WEAK extern asn_dec_rval_t __real_OCTET_STRING_decode_xer_auto(const asn_codec_ctx_t *, const asn_TYPE_descriptor_t *, void **, const char *, const void *, size_t);
NOCTX_WEAK extern asn_dec_rval_t __real_OCTET_STRING_decode_xer_base64(const asn_codec_ctx_t *, const asn_TYPE_descriptor_t *, void **, const char *, const void *, size_t);
NOCTX_WEAK extern asn_dec_rval_t __real_OCTET_STRING_decode_xer_binary(const asn_codec_ctx_t *, const asn_TYPE_descriptor_t *, void **, const char *, const void *, size_t);
NOCTX_WEAK extern asn_dec_rval_t __real_OCTET_STRING_decode_xer_hex(const asn_codec_ctx_t *, const asn_TYPE_descriptor_t *, void **, const char *, const void *, size_t);
NOCTX_WEAK extern asn_dec_rval_t __real_OCTET_STRING_decode_xer_utf8(const asn_codec_ctx_t *, const asn_TYPE_descriptor_t *, void **, const char *, const void *, size_t);
NOCTX_WEAK extern asn_dec_rval_t __real_OCTET_STRING_decode_jer_hex(const asn_codec_ctx_t *, const asn_TYPE_descriptor_t *, const asn_jer_constraints_t *, void **, const void *, size_t);
NOCTX_WEAK extern asn_dec_rval_t __real_OCTET_STRING_decode_jer_utf8(const asn_codec_ctx_t *, const asn_TYPE_descriptor_t *, const asn_jer_constraints_t *, void **, const void *, size_t);

/* Mirror of ANY.c's static ANY_jer_string_complete(): the default-mode
 * ANY_decode_jer() answers RC_WMORE for an unfinished JSON string before
 * delegating to the parser, while the -fno-ctx-members path delegates
 * directly.  The wrapper restores that pre-check (and the NULL-argument
 * RC_FAIL) so chunked ANY JER input behaves exactly as in the normal job. */
static int
noctx_jer_string_complete(const void *input, size_t size) {
    const uint8_t *bytes = (const uint8_t *)input;
    size_t i = 0;
    int escaped = 0;
    while(i < size && (bytes[i] == ' ' || bytes[i] == '\t'
                       || bytes[i] == '\r' || bytes[i] == '\n')) i++;
    if(i == size) return 0;
    if(bytes[i++] != '"') return 1;
    for(; i < size; i++) {
        if(!escaped && bytes[i] == '"') return 1;
        if(!escaped && bytes[i] == '\\') escaped = 1;
        else escaped = 0;
    }
    return 0;
}

asn_dec_rval_t
__wrap_ANY_decode_jer(const asn_codec_ctx_t *o, const asn_TYPE_descriptor_t *t,
                      const asn_jer_constraints_t *con, void **p,
                      const void *b, size_t s) {
    asn_dec_rval_t r;
    if(!asn1c_noctx_wrap_fallback || (o && o->ext_struct_ctx))
        return __real_ANY_decode_jer(o, t, con, p, b, s);
    if(!t || !p || (!b && s)) {
        r.code = RC_FAIL; r.consumed = 0;
        return r;
    }
    if(!s || !noctx_jer_string_complete(b, s)) {
        r.code = RC_WMORE; r.consumed = 0;
        return r;
    }
    NOCTX_WRAP_FRESH(p, t);
    {
        asn_codec_ctx_t c = noctx_arena_ctx(o);
        r = __real_ANY_decode_jer(&c, t, con, p, b, s);
        NOCTX_WRAP_MARK(p, t, r);
        return r;
    }
}

#define NOCTX_XER_WRAP(name)                                                  \
    asn_dec_rval_t __wrap_##name(const asn_codec_ctx_t *o,                    \
                                 const asn_TYPE_descriptor_t *t, void **p,    \
                                 const char *m, const void *b, size_t s) {    \
        if(!asn1c_noctx_wrap_fallback)                                        \
            return __real_##name(o, t, p, m, b, s);                           \
        if(o && o->ext_struct_ctx)                                            \
            return __real_##name(o, t, p, m, b, s);                           \
        NOCTX_WRAP_FRESH(p, t);                                                  \
        {                                                                     \
            asn_codec_ctx_t c = noctx_arena_ctx(o);                           \
            asn_dec_rval_t r = __real_##name(&c, t, p, m, b, s);              \
            NOCTX_WRAP_MARK(p, t, r);                                         \
            return r;                                                         \
        }                                                                     \
    }

#define NOCTX_JER_WRAP(name)                                                  \
    asn_dec_rval_t __wrap_##name(const asn_codec_ctx_t *o,                    \
                                 const asn_TYPE_descriptor_t *t,              \
                                 const asn_jer_constraints_t *con,            \
                                 void **p, const void *b, size_t s) {         \
        if(!asn1c_noctx_wrap_fallback)                                        \
            return __real_##name(o, t, con, p, b, s);                         \
        if(o && o->ext_struct_ctx)                                            \
            return __real_##name(o, t, con, p, b, s);                         \
        NOCTX_WRAP_FRESH(p, t);                                                  \
        {                                                                     \
            asn_codec_ctx_t c = noctx_arena_ctx(o);                           \
            asn_dec_rval_t r = __real_##name(&c, t, con, p, b, s);            \
            NOCTX_WRAP_MARK(p, t, r);                                         \
            return r;                                                         \
        }                                                                     \
    }

NOCTX_XER_WRAP(OCTET_STRING_decode_xer_auto)
NOCTX_XER_WRAP(OCTET_STRING_decode_xer_base64)
NOCTX_XER_WRAP(OCTET_STRING_decode_xer_binary)
NOCTX_XER_WRAP(OCTET_STRING_decode_xer_hex)
NOCTX_XER_WRAP(OCTET_STRING_decode_xer_utf8)
NOCTX_JER_WRAP(OCTET_STRING_decode_jer_hex)
NOCTX_JER_WRAP(OCTET_STRING_decode_jer_utf8)

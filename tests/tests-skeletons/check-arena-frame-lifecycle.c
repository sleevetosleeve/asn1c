/*
 * Unit test for the arena frame lifecycle (issue #15, -fno-ctx-members):
 * an arena frame must not outlive its structure. In default mode a fresh
 * decode into reused storage works because the fresh CALLOC (or the caller's
 * memset) zeroes the embedded _asn_ctx; with -fno-ctx-members the state lives
 * in the external arena keyed by (struct address, type key), so a decoder
 * that allocated its target structure in THIS decode call must release any
 * frame left behind by an earlier decode of a struct freed at the same
 * address, instead of resuming it mid-phase. That is what
 * asn_get_struct_ctx_fresh()/asn_get_struct_ctx_stack_fresh() provide;
 * the plain variants keep the resume semantics for RC_WMORE continuations.
 *
 * Part 1 asserts the invariant directly through the arena API, with a
 * deliberately planted stale frame at a deterministic (stack) address, so
 * the assertion does not depend on allocator behavior and stays meaningful
 * under every sanitizer configuration (an ASan-quarantined heap never
 * reproduces this bug class; see discussion #38).
 *
 * Part 2 is the end-to-end path the bug was observed on
 * (check-CER/check-BER-expected-tag family): decode through the
 * type-descriptor function pointer with ctx=0, free via op->free_struct()
 * — which frees the structure but leaves its arena frame behind — then
 * decode the same type again. Under the -fno-ctx-members test harness this
 * relies on the allocator reusing the freed address, which glibc does
 * deterministically; ASan's quarantine makes this part vacuously green
 * there, which is why Part 1 exists.
 *
 * Part 3 pins the borrowed-pointer ownership class: a frame classed
 * ASN_PTR_BORROWED_STATIC (SET JER/XER resume state points into a static
 * descriptor member table) must survive every release path without the
 * release attempting to free the static pointer, while owned classes
 * around it are still released. Deterministic under every sanitizer.
 */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <asn_application.h>
#include <asn_internal.h>
#include <constr_TYPE.h>
#include <OCTET_STRING.h>

static const unsigned char octets[] = {0x24, 0x80, 0x04, 0x01, 'Z', 0x00, 0x00};

/* A local arena with a codec context pointing at it, like a *_decode_ctx(). */
static asn_struct_external_ctx_t ext;
static asn_codec_ctx_t codec_ctx;

static void
init_arena(void) {
    memset(&ext, 0, sizeof(ext));
    memset(&codec_ctx, 0, sizeof(codec_ctx));
    codec_ctx.max_stack_size = ASN__DEFAULT_STACK_MAX;
    codec_ctx.ext_struct_ctx = &ext;
}

/* Part 1: planted stale frame vs. fresh and plain fetches. */
static void
check_fresh_api(void) {
    static OCTET_STRING_t reused;   /* deterministic stack address */
    static OCTET_STRING_t other;    /* a second, unrelated instance */
    void *scratch;
    void *unrelated_scratch;
    asn_struct_ctx_t *ctx;
    asn_struct_ctx_t *fresh;

    init_arena();
    memset(&reused, 0, sizeof(reused));
    memset(&other, 0, sizeof(other));

    /* Simulate a previous decode's finished frame for this address/key. */
    ctx = asn_get_struct_ctx_stack(&codec_ctx, &reused,
                                   ASN_CTX_OFFSET_EXTERNAL,
                                   &asn_SPC_OCTET_STRING_specs);
    assert(ctx);
    scratch = CALLOC(1, 16);  /* decoder scratch the frame must release */
    assert(scratch);
    ctx->phase = 4;
    ctx->ptr = scratch;
    ctx->left = 42;

    /* Plain fetch is the resume path: stale state must be preserved. */
    ctx = asn_get_struct_ctx_stack(&codec_ctx, &reused,
                                    ASN_CTX_OFFSET_EXTERNAL,
                                    &asn_SPC_OCTET_STRING_specs);
    assert(ctx);
    assert(ctx->phase == 4 && ctx->ptr == scratch && ctx->left == 42);

    /* Fresh fetch must release the stale frame and return a clean context. */
    fresh = asn_get_struct_ctx_stack_fresh(&codec_ctx, &reused,
                                           ASN_CTX_OFFSET_EXTERNAL,
                                           &asn_SPC_OCTET_STRING_specs);
    assert(fresh == ctx);
    assert(fresh->phase == 0 && fresh->step == 0 && fresh->left == 0
           && fresh->ptr == 0);

    /* The non-stack variant behaves the same on a fresh allocation. */
    fresh = asn_get_struct_ctx_fresh(&codec_ctx, &reused,
                                     ASN_CTX_OFFSET_EXTERNAL,
                                     &asn_SPC_OCTET_STRING_specs);
    assert(fresh == ctx);
    assert(fresh->phase == 0 && fresh->ptr == 0);

    /* A frame that does not exist yet is simply created, and an unrelated
     * frame is not clobbered by a fresh fetch under another key. */
    unrelated_scratch = CALLOC(1, 8);
    assert(unrelated_scratch);
    ctx->ptr = unrelated_scratch;
    fresh = asn_get_struct_ctx_stack_fresh(&codec_ctx, &other,
                                           ASN_CTX_OFFSET_EXTERNAL,
                                           (const void *)&ext /* distinct key */);
    assert(fresh && fresh != ctx);
    assert(fresh->phase == 0 && fresh->ptr == 0);
    assert(ctx->ptr == unrelated_scratch);  /* unrelated frame untouched */

    /* Whole-arena reset still releases everything (no double free). */
    asn_struct_external_ctx_reset(&ext);
    assert(ext.frames_used == 0 && ext.heap_frames == 0);

    /* The arena still works after all of the above. */
    ctx = asn_get_struct_ctx(&codec_ctx, &reused, ASN_CTX_OFFSET_EXTERNAL,
                             &asn_SPC_OCTET_STRING_specs);
    assert(ctx && ctx->phase == 0 && ctx->ptr == 0);
}

/* Part 2: the end-to-end path — decode, free via op->free_struct() (which
 * leaves the arena frame behind), decode again into a fresh target. */
static void
check_decode_reuse(void) {
    void *st = 0;
    asn_dec_rval_t r;
    int round;

    for(round = 1; round <= 3; round++) {
        st = 0;
        r = asn_DEF_OCTET_STRING.op->ber_decoder(
            NULL, &asn_DEF_OCTET_STRING, &st, octets, sizeof(octets), 1);
        if(r.code != RC_OK || r.consumed != sizeof(octets) || !st
           || ((OCTET_STRING_t *)st)->size != 1
           || ((OCTET_STRING_t *)st)->buf[0] != 'Z') {
            printf("check-arena-frame-lifecycle: decode round %d: code=%d "
                   "consumed=%zu\n",
                   round, (int)r.code, (size_t)r.consumed);
            exit(1);
        }
        /* Free exactly the way the tests do: the structure memory is
         * released, its arena frame (if any) is not. */
        asn_DEF_OCTET_STRING.op->free_struct(
            &asn_DEF_OCTET_STRING, st, ASFM_FREE_EVERYTHING);
    }
}

/* Part 3: borrowed-static frames are never freed on release, but owned
 * frames around them still are. */
static void
check_borrowed_static(void) {
    static int static_member_table[4];  /* stands in for a descriptor table */
    static OCTET_STRING_t borrowed;
    static OCTET_STRING_t owned;
    void *owned_scratch;
    asn_struct_ctx_t *ctx;

    init_arena();

    /* A borrowed-static frame whose ctx.ptr points into static memory. */
    ctx = asn_get_struct_ctx_borrowed_static(&codec_ctx, &borrowed,
                                             ASN_CTX_OFFSET_EXTERNAL,
                                             &asn_SPC_OCTET_STRING_specs);
    assert(ctx);
    ctx->phase = 5;
    ctx->ptr = (void *)&static_member_table[1];

    /* Re-affirming the class on an existing frame keeps the state intact
     * (this is the RC_WMORE resume path of the SET decoders). */
    ctx = asn_get_struct_ctx_borrowed_static(&codec_ctx, &borrowed,
                                             ASN_CTX_OFFSET_EXTERNAL,
                                             &asn_SPC_OCTET_STRING_specs);
    assert(ctx && ctx->phase == 5
           && ctx->ptr == (void *)&static_member_table[1]);

    /* The fresh variant releases the frame's state but NOT the static
     * pointer (the pre-fix code called free() on it). */
    ctx = asn_get_struct_ctx_borrowed_static_fresh(&codec_ctx, &borrowed,
                                                   ASN_CTX_OFFSET_EXTERNAL,
                                                   &asn_SPC_OCTET_STRING_specs);
    assert(ctx && ctx->phase == 0 && ctx->ptr == 0);

    /* An owned frame next to a borrowed one is still released properly. */
    ctx = asn_get_struct_ctx_borrowed_static(&codec_ctx, &borrowed,
                                             ASN_CTX_OFFSET_EXTERNAL,
                                             &asn_SPC_OCTET_STRING_specs);
    assert(ctx);
    ctx->ptr = (void *)&static_member_table[2];
    owned_scratch = CALLOC(1, 16);
    assert(owned_scratch);
    ctx = asn_get_struct_ctx(&codec_ctx, &owned, ASN_CTX_OFFSET_EXTERNAL,
                             &asn_SPC_OCTET_STRING_specs);
    assert(ctx);
    ctx->ptr = owned_scratch;

    /* Whole-arena reset: must free the owned scratch, must not even try
     * to free the static pointer (crash / ASan bad-free pre-fix), and must
     * leave the arena empty either way. */
    asn_struct_external_ctx_reset(&ext);
    assert(ext.frames_used == 0 && ext.heap_frames == 0);

    /* asn_struct_ctx_forget_range() shares the release path; a borrowed
     * static pointer inside the range must not be freed either. */
    ctx = asn_get_struct_ctx_borrowed_static(&codec_ctx, &borrowed,
                                             ASN_CTX_OFFSET_EXTERNAL,
                                             &asn_SPC_OCTET_STRING_specs);
    assert(ctx);
    ctx->ptr = (void *)&static_member_table[3];
    asn_struct_ctx_forget_range(&codec_ctx, &borrowed, sizeof(borrowed));
    assert(ctx->phase == 0 && ctx->ptr == 0);
}

int
main(void) {
    check_fresh_api();
    check_decode_reuse();
    check_borrowed_static();
    printf("check-arena-frame-lifecycle: OK\n");
    return 0;
}

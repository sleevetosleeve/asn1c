# Proposal: external decode context (`-fno-ctx-members`)

Status: design implemented, 2026-11-26 (issue #15); all phases landed:
Phase 0 (BER/CER, shared machinery: `-fno-ctx-members`, the arena, dual-path
fetches, sentinel-aware guards/free paths, tests) plus Phases 1-4, which add
the remaining per-codec `_ctx` entry points (`xer_decode_ctx`,
`jer_decode_ctx`, `oer_decode_ctx`, `uper_decode_ctx`, `aper_decode_ctx`,
`cbor_decode_ctx`) on top of the existing `ber_decode_ctx` / `asn_decode_ctx`.
A local prototype validated the mechanism earlier (see "Experiment
evidence"). Responsible party: asn1c maintainers (fork).

## Motivation

Every constructed generated type embeds a mutable parser-state member:

```c
typedef struct NetMsg {
    long id;
    struct body {
        body_PR present;
        union NetMsg__body_u { /* ... */ } choice;
        asn_struct_ctx_t _asn_ctx;   /* "Context for parsing across buffer boundaries" */
    } body;
    asn_struct_ctx_t _asn_ctx;
} NetMsg_t;
```

`asn_struct_ctx_t` is 24 bytes on LP64, so this costs 24 bytes per
constructed struct instance (the example above: 2 in `NetMsg_t` plus 1 inside
each by-value choice member; measured `sizeof(NetMsg_t)` = 104 vs 32 without
the members). Beyond size, the embedded member makes generated structs
non-plain data: they cannot be blindly `memcpy`'d, memset, serialized, or
placed in bulk arrays (`SEQUENCE OF`) without dragging parser scratch along,
and the hidden mutable state is a thread-safety footgun.

The Rust backend of this fork already uses the target model: generated Rust
values are plain data (fields and `Option<T>` only; see
`docs/rust/code-generation.md`), decoders take an input slice plus caller-owned
budgets (`Limits`) and return `Decoded<T> { value, consumed_bits,
consumed_bytes }` (`rust/asn1c-runtime/src/lib.rs`), and the per-record parse
state (`RecordContext`, `SequenceReader` in `rust/asn1c-runtime/src/ber.rs`)
lives in decoder-owned cursor objects, not in the value. This proposal brings
the C backend to the same model: keep the value clean, move the "notebook"
out of the struct into a caller-owned external context passed at the call site:

```c
asn_struct_external_ctx_t ext = {0};   /* caller-owned, reused across RC_WMORE */
asn_dec_rval_t dr = ber_decode_ctx(0, &asn_DEF_NetMsg, (void **)&msg, &ext,
                                  pkt->data, pkt->dataLength);
```

## Background: how `_asn_ctx` is wired today

- Type: `asn_struct_ctx_t { short phase; short step; int context; void *ptr;
  ber_tlv_len_t left; }` (`skeletons/constr_TYPE.h:30`).
- Emission: one macro `PCTX_DEF` (`libasn1compiler/asn1c_C.c:119`) used at 5
  emission points, plus 6 `offsetof(T, _asn_ctx)` descriptor sites
  (`asn1c_C.c:470,738,899,1272,1710,2181`).
- Runtime coupling is offset-based, not name-based: the specifics structs
  (`asn_SEQUENCE_specifics_t`, `asn_SET_specifics_t`, `asn_CHOICE_specifics_t`,
  `asn_SET_OF_specifics_t`) carry `ctx_offset`, and decoders fetch the context
  with `ctx = (asn_struct_ctx_t *)((char *)st + specs->ctx_offset)` — 21 fetch
  sites across 37 skeleton files (86 `ctx_offset` references), spanning
  BER/CER, XER, JER, OER, UPER/APER, CBOR paths.
- Two free routines also touch it: `FREEMEM(ctx->ptr)` in
  `skeletons/constr_SEQUENCE.c` and `skeletons/constr_SET.c` (decoder scratch,
  e.g. open-type stacks).
- Fixed skeleton structs embed the member directly: `BIT_STRING.h:20`,
  `OCTET_STRING.h:18`.
- Several codecs guard with `sizeof(asn_struct_ctx_t) > struct_size -
  ctx_offset` (e.g. `constr_SEQUENCE_jer.c:128`, `ANY.c:202`,
  `constr_SET_uper.c:91`, `cer_encoder.c:2733`).
- Two facts make externalizing tractable: `ber_check_tags()` already takes
  `opt_ctx` explicitly (`ber_decoder.h:58`), and `asn_codec_ctx_t` is already
  threaded through every decoder call; `ber_decode()` already copies it onto
  the stack (`ber_decoder.c:40-56`).

## Experiment evidence (sandbox prototype, 2026-11-26, not committed)

The compiler was built from a clean `git archive` export with a pinned
conda-forge toolchain (autoconf 2.71, automake 1.16.5, bison 3.8.2, flex 2.6.4);
`tests/tests-asn1c-compiler` passed 14/14. For a NetMsg-like schema
(SEQUENCE { id INTEGER, body CHOICE { three SEQUENCE alternatives } }):

- Real generated code, embedded ctx: `sizeof(NetMsg_t)` = 104; full-buffer,
  1-byte-chunked and 3-byte-chunked `ber_decode` all pass.
- Prototype with external ctx (members removed from generated structs,
  `ctx_offset` set to sentinel `(unsigned)-1`, arena carried in a
  `asn_codec_ctx_t` field, entry point `ber_decode_ext(..., &arena, ...)`,
  only `constr_SEQUENCE_ber.c` / `constr_CHOICE_ber.c` / `constr_SEQUENCE.c`
  patched): `sizeof(NetMsg_t)` = 32; identical decodes all pass; AddressSanitizer
  reports no memory errors; the arena held 3 frames (NetMsg, inner CHOICE,
  chosen alternative), one per nested struct instance.
- Reset semantics match the embedded model: re-decoding into the same struct
  requires resetting the state (arena reset externally vs `ASN_STRUCT_RESET`
  embedded); forgetting it behaves the same in both designs.

## Proposal

### 1. Codegen flag: `-fno-ctx-members`

With the flag, the compiler omits the `PCTX_DEF` member from generated
constructed structs and emits the sentinel `ctx_offset = (unsigned)-1` in the
specifics; `struct_size` shrinks automatically. Without the flag, output is
byte-identical to today (upstream-compatible default).

Scope note: `BIT_STRING_t` and `OCTET_STRING_t` are fixed skeleton structs and
keep their embedded member; the dual-path decoders below make the mixed mode
work (arena path is valid for any struct). The flag is documented as
affecting generated types only.

### 2. External context type — one definition, shared by all types

Defined in `skeletons/constr_TYPE.h` next to `asn_struct_ctx_t`:

- `asn_struct_ctx_frame_t { void *st; const void *type_key; asn_struct_ctx_t ctx; }`
  — one frame per struct instance currently being parsed; keyed by the
  (instance address, type specifics) pair. The type key is required because an
  inline member at offset 0 (e.g. a single-member SEQUENCE wrapper) makes the
  child structure share the parent's base address; address-only keying aliased
  the two frames and broke EXPLICIT-tag decoding of such wrappers (found
  2026-11-27 via converter-example on a `SEQUENCE { x [1] EXPLICIT ... }`
  fixture; fixed by keying on the specifics pointer, which is unique per type).
- `asn_struct_external_ctx_t` — the arena, one per top-level decode operation:
  an inline array of 8 frames (`ASN_EXT_CTX_INLINE_FRAMES = 8`) plus an
  optional heap overflow (an array of pointers to individually allocated
  frames — decoders hold `asn_struct_ctx_t *` across nested calls, so frames
  must never move when the array grows; found as heap-use-after-free on the
  PKIX1 certificate in `-fno-ctx-members` mode, which needs >8 frames), so the
  common case needs no allocation.
- Helpers (type-agnostic, no vtable change):
  `asn_ext_ctx_get(arena, st, type_key)` (find-or-create a zeroed frame),
  `asn_struct_external_ctx_reset(arena)` (free every frame's `ctx->ptr`
  scratch, free the heap overflow, zero the arena),
  `asn_get_struct_ctx(opt_codec_ctx, st, ctx_offset, type_key)` (dual-path
  fetch used by all decoder sites: the arena is consulted **only** for the
  `ASN_CTX_OFFSET_EXTERNAL` sentinel; a real offset always resolves to the
  embedded member, because decoders that run through stack-temporary view
  structs (the ANY text/JER/XER adapters) reuse those addresses and would
  collide in an address-keyed arena), and `asn_ctx_offset_valid(struct_size,
  ctx_offset)` (sentinel-aware layout guard).
- Carried inside `asn_codec_ctx_t` as a `void *ext_struct_ctx` field (a `void *`
  avoids header cycles); set by the `*_decode_ctx` entry points on their stack
  copy of the codec context, so it reaches every nested decoder through the
  existing parameter.

### 3. Entry points: siblings, not signature changes

Per codec: `ber_decode_ctx`, `xer_decode_ctx`, `jer_decode_ctx`,
`oer_decode_ctx`, `uper_decode_ctx`, `aper_decode_ctx`, `cbor_decode_ctx`, plus
an `asn_decode_ctx` dispatcher, with signature

```c
asn_dec_rval_t ber_decode_ctx(const asn_codec_ctx_t *opt_codec_ctx,
    const asn_TYPE_descriptor_t *td, void **struct_ptr,
    asn_struct_external_ctx_t *ext_ctx, const void *buffer, size_t size);
```

Caller contract: `asn_struct_external_ctx_t ext = {0};` once, pass `&ext` on
every call, reuse it unchanged across `RC_WMORE` resumes (frames must survive
between calls — that is the point of externalizing), and call
`asn_struct_external_ctx_reset(&ext)` before a fresh decode into the same
structs. Encoders are untouched (they never use ctx).

Compatibility contract: plain `ber_decode()` & co. cannot resume
`-fno-ctx-members` output (a temporary arena would die on `RC_WMORE`), so
constructed types decoded through them fail with `RC_FAIL`. This is
documented; the flag and the `_ctx` entry points are used together.
Refined after Phases 1-4: the `RC_FAIL` contract holds for the resumable
codecs (BER/CER, XER, JER, OER), whose decoders fetch the context at decode
time. UPER/APER/CBOR decoders never fetch the embedded context at decode
time (PER is single-shot by design; the CBOR/PER `ctx_offset` uses are
layout guards only), so their plain entry points keep decoding
`-fno-ctx-members` output successfully; the `_ctx` variants exist for API
symmetry and pass the arena through `asn_codec_ctx_t` unchanged.

### 4. Decoder and runtime changes

- The 21 `st + specs->ctx_offset` fetch sites become dual-path:
  `ctx = arena ? asn_ext_ctx_get(arena, st) : (asn_struct_ctx_t *)((char *)st + specs->ctx_offset)`,
  failing cleanly when the sentinel is set but no arena is present.
- Free routines (`constr_SEQUENCE.c`, `constr_SET.c`) skip the embedded
  `FREEMEM(ctx->ptr)` when the sentinel is set; scratch is released through
  `asn_ext_ctx_release_frame` instead.
- The `sizeof(asn_struct_ctx_t) > struct_size - ctx_offset` guards are skipped
  when the sentinel is set (the arena provides the room).
- New macros `ASN_STRUCT_RESET_CTX(asn_DEF, ptr, ext)` and
  `ASN_STRUCT_FREE_CTX(asn_DEF, ptr, ext)`: existing `free_struct` (sentinel
  aware) plus `asn_struct_external_ctx_reset(ext)`. **Decision: no new field
  in `asn_TYPE_operation_s` and no `free_struct_ctx` method** — all scratch
  is generic `ctx->ptr`, so type-agnostic helpers suffice. Resetting the whole
  arena (not one frame) is what makes re-decoding into the same struct work,
  matching the embedded model where `ASN_STRUCT_RESET` zeroes nested ctxs too.
- Partial decoding: the arena's lifetime is caller-controlled; with
  `preserve_partial_decoding` the frames stay alive after `RC_FAIL` until the
  caller resets, so partially decoded structures remain inspectable.
- Thread safety: one arena per decode operation; never shared across threads
  (same rule as the stack-allocated `asn_codec_ctx_t` requirement).

## Extension to the fixed string types (2026-11-28)

`-fno-ctx-members` also removes `_asn_ctx` from the fixed skeleton types
`OCTET_STRING_t`, `BIT_STRING_t`, `ANY_t` (and thereby all `XxxString_t`
typedefs, plus `BMPString_t`/`UniversalString_t` which alias them):

- The members are guarded by `#ifndef ASN1C_NO_CTX_MEMBERS` in the three
  headers; the flag makes `asn1c` write `#define ASN1C_NO_CTX_MEMBERS 1` into
  the generated `asn_config.h`, so every translation unit in the project
  (including the copied skeletons) agrees on the layout. A prebuilt skeletons
  library must be rebuilt with `-DASN1C_NO_CTX_MEMBERS`. This is a build-wide
  mode by design: mixing layouts is ABI-unsafe.
- The fixed specifics (`asn_SPC_OCTET_STRING_specs` etc.) record
  `OCTET_STRING_CTX_OFFSET` / `BIT_STRING_CTX_OFFSET` / `ANY_CTX_OFFSET`
  (sentinel under the macro), and the `offsetof(...)` validation sites
  (`constr_SET.c`, `OCTET_STRING_ber.c`, `ANY*.c`) use those macros.
- Under the macro `ANY_t` is `typedef OCTET_STRING_t ANY_t` (layout-identical,
  `size_t size` instead of `int size`), so the ANY codec adapters decode
  directly into the heap `ANY_t` — no stack view, and the arena keys on the
  real, stable value address (the stack-view shuttle collided across
  sequential ANYs; that was the PKIX1 failure fixed in #26).
- The octet-string BER/CER `_stack` scratch in `ctx->ptr` is a linked chain,
  so arena frames carry a `ptr_class` ownership class (enum `asn_ptr_class`,
  superseding the old `ptr_is_stack` flag; set via
  `asn_get_struct_ctx_stack()` at the three string fetch sites) and
  `asn_struct_external_ctx_reset()` frees the whole chain via
  `asn__free_decode_stack()` instead of just the head.
- `ctx->ptr` is not always owned scratch: the SET JER/XER decoders store a
  *borrowed static* descriptor member table there as resume state. Frames
  classed `ASN_PTR_BORROWED_STATIC` (set via the
  `asn_get_struct_ctx_borrowed_static[_fresh]()` variants at those two
  acquisition sites) are never freed by the release paths — freeing the
  global would crash. `ASN_PTR_BORROWED_STACK_UNSAVED` is the reserved
  counterpart for pointers into storage that dies with the decoder
  invocation; no current decoder uses it.
- `_xer_decode_state` (XER incremental hex/base64 state) deliberately stays
  embedded in `OCTET_STRING_t` for now — it is not `asn_struct_ctx_t` and would
  need its own arena slot; possible follow-up.
- Test-suite note: the `tests-skeletons` unit tests call the plain entry points
  on string types and therefore only run in default mode (under the macro, plain
  entry points return a clean `RC_FAIL` by design). Macro-mode coverage lives
  in `tests-c-compiler` `check-610.-fno-ctx-members.c`, the smoke
  `check-ext-ctx.sh` StrMsg vector, and the PKIX1 example `make check`.

## Rollout plan

1. Phase 0 — BER/CER (shared machinery), arena + helpers + `ber_decode_ctx`,
   regression harness.
2. Phase 1 — XER, JER. Phase 2 — OER. Phase 3 — UPER/APER (SET/SET-OF sites).
   Phase 4 — CBOR.
3. `converter-example.c` (and thereby the `-pdu=...` PDU-collection mode)
   now decodes through `asn_decode_ctx` / `uper_decode_ctx` / `aper_decode_ctx`
   with a file-scope arena and frees via `ASN_STRUCT_FREE_CTX`, so it works
   unchanged with both default and `-fno-ctx-members` generated code (the arena
   is consulted only for the sentinel offset; default code keeps using its
   embedded members). Previously deferred
   until all codecs had `_ctx` versions (decision recorded 2026-11-26, lifted
   2026-11-27); covered by `tests/tests-asn1c-smoke/check-ext-ctx.sh`.

Each phase lands with tests in `tests/tests-c-compiler`, expected-output tests
in `tests/tests-asn1c-compiler` for `-fno-ctx-members` (`-P` output contains
no `_asn_ctx` member and the sentinel offset), and both generation modes must
pass the existing suites.

## Testing

- Chunked-decode driver per type: encode once, then decode full-buffer,
  1-byte chunks and 3-byte chunks, using the accumulate/feed/consume pattern
  (append chunk to a pending buffer, decode, `memmove` away `dr.consumed`,
  repeat until `RC_OK`), asserting field equality with the original. This is
  the regression that proves `RC_WMORE` resume works with the external arena.
- AddressSanitizer/UBSan runs of the above; both `-fno-ctx-members` and default
  modes under `make check`.

## Decisions log

- 2026-11-26: one codegen flag `-fno-ctx-members`; runtime `_ctx` entry points
  always compiled; plain entry points incompatible with the flag (contract).
- 2026-11-26: caller-owned typed `asn_struct_external_ctx_t *` parameter (not a
  `void **` out-param); inline frame capacity 8 with heap overflow.
- 2026-11-26: type-agnostic arena helpers; no `asn_TYPE_operation_s` change.
- 2026-11-26: converter-example/PDU helpers deferred until all decoders are
  onboarded.
- 2026-11-26: sentinel value `(unsigned)-1` for `ctx_offset`.
- 2026-11-27: arena frames keyed by (struct address, type specifics), not
  address alone — inline members at offset 0 alias the parent's address
  (regression found by check-BER-retag's `Nested` fixture through the
  onboarded converter-example; locked by `Wrap` in the 610 module, the
  check-ext-ctx unit test, and the check-ext-ctx smoke test).
- 2026-11-28: heap overflow frames are individually allocated behind a pointer
  array so their addresses (and the ctx pointers decoders hold across nested
  decode calls) survive array growth — fixes a heap-use-after-free in SET-OF
  BER decode of the PKIX1 certificate with >8 live frames under
  -fno-ctx-members (ASan).
- 2026-11-28: fixed string types (OCTET_STRING_t/BIT_STRING_t/ANY_t) join the
  flag under the ASN1C_NO_CTX_MEMBERS macro; ANY_t becomes a typedef of
  OCTET_STRING_t in this mode and the ANY adapters drop the stack view.
- 2026-11-28: fetch rule changed from "arena wins whenever present" to "arena
  only for the sentinel offset" — the PKIX1 example (ANY members decoded via
  stack view structs in ANY.c's ANY_text_prepare) collided in the arena because
  the view address and its specifics are reused across sequential ANYs.
  With a real offset the embedded member is authoritative again; the
  (st, type_key) keying stays, since -fno-ctx-members code is all-sentinel and
  offset-0 inline members still alias there. Found via the manual c-cpp.yml
  run on vlm_master (PKIX1 example check-ber).
- 2026-11-27: `converter-example.c` onboarded onto the `_ctx` entry points
  with a file-scope arena; the arena-wins-when-present fetch rule makes the
  same binary correct for both codegen modes. Arena helpers unit-tested in
  `tests/tests-skeletons/check-ext-ctx.c` (inline capacity, heap overflow,
  reset, dual-path fetch).
- 2026-11-26: Phases 1-4 landed as one change: `xer_decode_ctx`,
  `jer_decode_ctx`, `oer_decode_ctx`, `uper_decode_ctx`, `aper_decode_ctx`,
  `cbor_decode_ctx` all follow the `ber_decode_ctx` pattern (always stack-copy
  the codec context, set `ext_struct_ctx`, dispatch). `uper_decode` /
  `aper_decode` were split into a static `*_impl` taking the arena so the
  plain entry points keep their exact former behavior. Decoder headers
  declare the arena parameter as `struct asn_struct_external_ctx_s *` (the
  tag forward-declared in `asn_application.h`), because `uper_decoder.h` /
  `aper_decoder.h` are included from `asn_internal.h` before the typedef in
  `constr_TYPE.h` is visible. PER/CBOR plain entry points intentionally still
  decode `-fno-ctx-members` output (they never fetch ctx at decode time).

## References

- `skeletons/constr_TYPE.h`, `skeletons/ber_decoder.{c,h}`,
  `skeletons/asn_codecs.h`, `libasn1compiler/asn1c_C.c` — current mechanism.
- `docs/rust/runtime.md`, `docs/rust/code-generation.md`,
  `rust/asn1c-runtime/src/{lib.rs,ber.rs}` — the Rust-side model this mirrors.
- `docs/jer-streaming-design.md` — related streaming/resume design.

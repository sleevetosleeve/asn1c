# -fno-ctx-members shared-arena stale-frame reproducer

`repro.c` is a minimal deterministic reproducer for the tests-skeletons decode
assertion failures (check-CER, check-BER-expected-tag, check-XER-octstr-pdu
family) discussed in sleevetosleeve/asn1c discussion #38.

Summary: with `-DASN1C_NO_CTX_MEMBERS` the decode state lives in the external
arena, keyed by `(struct address, type key)` (skeletons/constr_TYPE.c,
`asn_ext_ctx_get2`). `asn_DEF_X.op->free_struct()` frees the struct but not its
arena frame, and decodes through `asn_DEF_X.op->ber_decoder(NULL, ...)` bypass
the compile-time compat layer's fresh-decode arena reset. Without ASan's
quarantine, malloc re-uses the just-freed address, so the next fresh decode of
the same type resumes the stale frame mid-phase and returns garbage
(observed: `RC_OK` with `consumed=0` and an empty string, where default mode
returns `RC_OK` consuming all 7 bytes).

Build against a no-ctx build tree `$B` (after `make -C skeletons check
CC=tests/no-ctx-cc`). Note: against the fixed skeletons (PR for the arena
lifecycle fix), the link must wrap the fresh-ctx symbols as well; against
the unfixed skeletons (commit 0d0a6528), the two original wraps suffice.

    cc -g -O0 -DHAVE_CONFIG_H -I$B -I$B/skeletons \
       -DASN1C_NO_CTX_MEMBERS \
       diagnostics/no-ctx-stale-arena/repro.c \
       $B/tests/no-ctx-wrap.o \
       -Wl,--wrap=asn_get_struct_ctx -Wl,--wrap=asn_get_struct_ctx_stack \
       -Wl,--wrap=asn_get_struct_ctx_fresh -Wl,--wrap=asn_get_struct_ctx_stack_fresh \
       -Wl,--wrap=asn_struct_ctx_forget_range \
       $B/skeletons/.libs/libasn1cskeletons.a -lm

With the fix, the reproducer goes RED -> GREEN in every configuration
(nosan / UBSan-only / ASan / UBSan+ASan), 3/3 runs each; default mode
stays GREEN throughout, as required by the acceptance criteria in
discussion #38 (adjudication, Ruling 2).

Expected results (3/3 deterministic each, 2026-11-27 sandbox):

| build                  | default mode | no-ctx | no-ctx + ASan quarantine=0 |
|------------------------|--------------|--------|----------------------------|
| repro exit             | 0 (OK)       | 1 (REPRODUCED) | 1 (REPRODUCED)        |
| no-ctx + ASan (default)|              | 0 (OK) |                            |

#ifndef ASN1C_NOCTX_DISARM_H
#define ASN1C_NOCTX_DISARM_H
/*
 * Strong definition of the link-time fallback flag, overriding the weak
 * default (1) in tests/no-ctx-wrap.o.  tests/no-ctx-cc force-includes this
 * header when compiling the -fno-ctx-members contract tests
 * (check-610.-fno-ctx-members.c, check-ext-ctx.c): their binaries link
 * no-ctx-wrap.o (via LIBS/--wrap) but must keep observing plain entry
 * points fail with RC_FAIL on -fno-ctx-members code, so the default-arena
 * fallback in the wrappers must stay disarmed there.
 */
int asn1c_noctx_wrap_fallback = 0;
#endif /* ASN1C_NOCTX_DISARM_H */

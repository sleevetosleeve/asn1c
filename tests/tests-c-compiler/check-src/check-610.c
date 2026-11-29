/*
 * check-610.c
 *
 * Default-mode companion of check-610.-fno-ctx-members.c: same module
 * (610-ext-ctx-ber-OK.asn1) generated WITHOUT -fno-ctx-members, so NetMsg_t
 * keeps its embedded _asn_ctx members and plain decode entry points must
 * keep working for every codec (embedded-ctx regression).
 */
#undef	NDEBUG
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>

#include <NetMsg.h>
#include <Wrap.h>
#include <StrMsg.h>
#include <asn_application.h>
#include <der_encoder.h>
#include <ber_decoder.h>

static uint8_t enc_buf[2048];
static size_t enc_len;
static int
enc_cb(const void *buf, size_t size, void *key) {
	(void)key;
	if(enc_len + size > sizeof(enc_buf)) return -1;
	memcpy(enc_buf + enc_len, buf, size);
	enc_len += size;
	return 0;
}

static int
decode_chunked(const uint8_t *buf, size_t len, size_t chunk, NetMsg_t **out) {
	NetMsg_t *msg = NULL;
	uint8_t pend[512];
	size_t plen = 0, off = 0;
	for(;;) {
		while(plen < sizeof(pend) && off < len) {
			size_t n = len - off;
			if(n > chunk) n = chunk;
			memcpy(pend + plen, buf + off, n);
			plen += n; off += n;
		}
		if(plen == 0) return -3;
		asn_dec_rval_t dr = ber_decode(0, &asn_DEF_NetMsg, (void **)&msg, pend, plen);
		if(dr.consumed > plen) return -4;
		memmove(pend, pend + dr.consumed, plen - dr.consumed);
		plen -= dr.consumed;
		if(dr.code == RC_OK) {
			if(plen != 0) return -2;
			*out = msg;
			return 0;
		}
		if(dr.code == RC_WMORE) {
			if(off >= len) return -3;
			continue;
		}
		return -1;
	}
}

static int
check(const NetMsg_t *m) {
	if(!m) return 1;
	if(m->id != 42) return 2;
	if(m->body.present != body_PR_worldRequest) return 3;
	if(m->body.choice.worldRequest.x != 7) return 4;
	if(m->body.choice.worldRequest.flag == 0) return 5;
	return 0;
}

int
main(int ac, char **av) {
	uint8_t buf[256];
	NetMsg_t src;
	NetMsg_t *dec = NULL;
	int rc;

	(void)ac; (void)av;

	memset(&src, 0, sizeof(src));
	src.id = 42;
	src.body.present = body_PR_worldRequest;
	src.body.choice.worldRequest.x = 7;
	src.body.choice.worldRequest.flag = 1;

	asn_enc_rval_t er = der_encode_to_buffer(&asn_DEF_NetMsg, &src, buf, sizeof(buf));
	if(er.encoded == (ssize_t)-1) { printf("ENCODE FAIL\n"); return 1; }
	printf("encoded %zd bytes, sizeof(NetMsg_t)=%zu\n",
		(ssize_t)er.encoded, sizeof(NetMsg_t));
	assert(sizeof(NetMsg_t) >= 64);	/* embedded ctx members present */

	rc = ber_decode(0, &asn_DEF_NetMsg, (void **)&dec, buf, er.encoded).code == RC_OK ? 0 : -1;
	if(rc == 0) rc = check(dec);
	printf("full-buffer ber_decode: %s (rc=%d)\n", rc == 0 ? "PASS" : "FAIL", rc);
	if(rc) return 1;
	ASN_STRUCT_FREE(asn_DEF_NetMsg, dec);
	dec = NULL;

	rc = decode_chunked(buf, er.encoded, 1, &dec);
	if(rc == 0) rc = check(dec);
	printf("chunked(1B) ber_decode: %s (rc=%d)\n", rc == 0 ? "PASS" : "FAIL", rc);
	if(rc) return 1;
	ASN_STRUCT_FREE(asn_DEF_NetMsg, dec);

	dec = NULL;
	rc = decode_chunked(buf, er.encoded, 3, &dec);
	if(rc == 0) rc = check(dec);
	printf("chunked(3B) ber_decode: %s (rc=%d)\n", rc == 0 ? "PASS" : "FAIL", rc);
	if(rc) return 1;

	ASN_STRUCT_FREE(asn_DEF_NetMsg, dec);
	dec = NULL;

	/* Every codec through the plain generic dispatcher (embedded ctx). */
	{
		struct { const char *name; enum asn_transfer_syntax ats; } codecs[] = {
			{"BER", ATS_BER}, {"XER", ATS_BASIC_XER}, {"JER", ATS_JER},
			{"OER", ATS_BASIC_OER}, {"UPER", ATS_UNALIGNED_BASIC_PER},
			{"APER", ATS_ALIGNED_BASIC_PER}, {"CBOR", ATS_CBOR},
		};
		for(unsigned i = 0; i < sizeof(codecs)/sizeof(codecs[0]); i++) {
			enc_len = 0;
			asn_enc_rval_t erc = asn_encode(0, codecs[i].ats,
				&asn_DEF_NetMsg, &src, enc_cb, 0);
			if(erc.encoded == (ssize_t)-1) {
				printf("%s: ENCODE FAIL\n", codecs[i].name);
				return 1;
			}
			NetMsg_t *m = NULL;
			asn_dec_rval_t dr = asn_decode(0, codecs[i].ats,
				&asn_DEF_NetMsg, (void **)&m, enc_buf, enc_len);
			rc = (dr.code == RC_OK) ? check(m) : -1;
			printf("%s: plain asn_decode full: %s (code=%d rc=%d)\n",
				codecs[i].name, rc == 0 ? "PASS" : "FAIL", dr.code, rc);
			if(rc) return 1;
			if(m) ASN_STRUCT_FREE(asn_DEF_NetMsg, m);
		}
	}

	/* Aliasing regression in default mode too: Wrap.only is inline at
	   offset 0 and shares the parent's base address. */
	{
		uint8_t wbuf[64];
		Wrap_t wsrc;
		memset(&wsrc, 0, sizeof(wsrc));
		wsrc.only.v = 99;
		asn_enc_rval_t wer = der_encode_to_buffer(&asn_DEF_Wrap, &wsrc,
			wbuf, sizeof(wbuf));
		if(wer.encoded == (ssize_t)-1) { printf("WRAP ENCODE FAIL\n"); return 1; }
		Wrap_t *w = NULL;
		asn_dec_rval_t dr = ber_decode(0, &asn_DEF_Wrap, (void **)&w,
			wbuf, (size_t)wer.encoded);
		rc = (dr.code == RC_OK && w && w->only.v == 99) ? 0 : -1;
		printf("wrap ber_decode full: %s (code=%d rc=%d)\n",
			rc == 0 ? "PASS" : "FAIL", dr.code, rc);
		if(rc) return 1;
		if(w) ASN_STRUCT_FREE(asn_DEF_Wrap, w);
	}

	/* Fixed string types in default mode (embedded _asn_ctx retained). */
	{
		uint8_t sbuf[256];
		StrMsg_t ssrc;
		uint8_t os_bytes[] = {0xde, 0xad, 0xbe, 0xef};
		uint8_t bs_bytes[] = {0xf0, 0x80};
		uint8_t any_a[] = {0x05, 0x00};
		uint8_t any_b[] = {0x04, 0x02, 0x55, 0x54};
		memset(&ssrc, 0, sizeof(ssrc));
		ssrc.os.buf = os_bytes; ssrc.os.size = sizeof(os_bytes);
		ssrc.bs.buf = bs_bytes; ssrc.bs.size = sizeof(bs_bytes); ssrc.bs.bits_unused = 1;
		ssrc.nbs.buf = bs_bytes; ssrc.nbs.size = 1; ssrc.nbs.bits_unused = 5;
		ssrc.a.buf = any_a; ssrc.a.size = sizeof(any_a);
		ssrc.b.buf = any_b; ssrc.b.size = sizeof(any_b);
		printf("sizeof: OCTET_STRING_t=%zu BIT_STRING_t=%zu ANY_t=%zu StrMsg_t=%zu\n",
			sizeof(OCTET_STRING_t), sizeof(BIT_STRING_t), sizeof(ANY_t), sizeof(StrMsg_t));
		asn_enc_rval_t ser = der_encode_to_buffer(&asn_DEF_StrMsg, &ssrc, sbuf, sizeof(sbuf));
		if(ser.encoded == (ssize_t)-1) { printf("STR ENCODE FAIL\n"); return 1; }
		StrMsg_t *sm = NULL;
		asn_dec_rval_t dr = ber_decode(0, &asn_DEF_StrMsg, (void **)&sm,
			sbuf, (size_t)ser.encoded);
		rc = (dr.code == RC_OK && sm && sm->os.size == 4 && sm->b.size == 4
			&& sm->b.buf[0] == 0x04) ? 0 : -1;
		printf("strmsg ber_decode full: %s (code=%d rc=%d)\n",
			rc == 0 ? "PASS" : "FAIL", dr.code, rc);
		if(rc) return 1;
		if(sm) ASN_STRUCT_FREE(asn_DEF_StrMsg, sm);
	}

	printf("ALL PASS\n");
	return 0;
}

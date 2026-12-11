/*
 * Copyright (c) 2003-2017 Lev Walkin <vlm@lionet.info>. All rights reserved.
 * Redistribution and modifications are permitted subject to BSD license.
 */
/*
 * This file contains the declaration structure called "ASN.1 Type Definition",
 * which holds all information necessary for encoding and decoding routines.
 * This structure even contains pointer to these encoding and decoding routines
 * for each defined ASN.1 type.
 */
#ifndef	_CONSTR_TYPE_H_
#define	_CONSTR_TYPE_H_

#include "asn_internal.h"

#include <ber_tlv_length.h>
#include <ber_tlv_tag.h>

#ifdef __cplusplus
extern "C" {
#endif

struct asn_TYPE_descriptor_s;	/* Forward declaration */
struct asn_TYPE_member_s;	/* Forward declaration */

/*
 * This type provides the context information for various ASN.1 routines,
 * primarily ones doing decoding. A member _asn_ctx of this type must be
 * included into certain target language's structures, such as compound types.
 */
typedef struct asn_struct_ctx_s {
	short phase;		/* Decoding phase */
	short step;		/* Elementary step of a phase */
	int context;		/* Other context information */
	void *ptr;		/* Decoder-specific stuff (stack elements) */
	ber_tlv_len_t left;	/* Number of bytes left, -1 for indefinite */
} asn_struct_ctx_t;

/*
 * Sentinel ctx_offset: the structure has no embedded _asn_ctx member.
 * Emitted by "asn1c -fno-ctx-members"; decoders must then use the external
 * decode context (asn_struct_external_ctx_t) carried in asn_codec_ctx_t.
 */
#define ASN_CTX_OFFSET_EXTERNAL ((unsigned)-1)

/*
 * External decode context: a per-decode-operation arena of parsing contexts,
 * one frame per structure instance currently being decoded, keyed by the
 * instance address. A single definition is shared by all generated types.
 * The caller owns the arena: zero-initialize it once, reuse it across
 * RC_WMORE resumes, and reset it with asn_struct_external_ctx_reset() before
 * a fresh decode.
 */

/*
 * Ownership class of ctx->ptr for the external-arena frames below. It is
 * consulted only by the arena's release paths (asn_struct_external_ctx_reset
 * and the fresh-allocation releases): default-mode code stores the parsing
 * context in the embedded _asn_ctx member, and nothing in default mode frees
 * ctx->ptr on reset, so the classes matter only for -fno-ctx-members code.
 * Values 0 and 1 keep the historical meanings of ptr_is_stack == 0/1.
 */
enum asn_ptr_class {
	/* ctx.ptr is a single FREEMEM-owned scratch block. */
	ASN_PTR_OWNED_HEAP = 0,
	/* ctx.ptr is a struct _stack chain (octet-string BER/CER decoder). */
	ASN_PTR_OWNED_STACKCHAIN = 1,
	/* ctx.ptr points into static memory (descriptor member tables kept as
	 * resume state by the SET JER/XER decoders). Never freed: freeing it
	 * would free a global (glibc: "free(): invalid pointer"). */
	ASN_PTR_BORROWED_STATIC = 2,
	/* ctx.ptr points at storage owned by a decoder stack frame that ends
	 * with the invocation and is not saved anywhere. Never freed. No
	 * current decoder stores this class; it is reserved so the release
	 * paths already distinguish "borrowed" from "owned". */
	ASN_PTR_BORROWED_STACK_UNSAVED = 3
};

typedef struct asn_struct_ctx_frame_s {
	void *st;		/* Structure instance this frame belongs to */
	const void *type_key;	/* Owning type specifics: distinguishes nested
				   inline members that share the same base address
				   (e.g. a single-member SEQUENCE wrapper), which a
				   purely address-keyed arena could not tell apart */
	unsigned char ptr_class;	/* enum asn_ptr_class: how the release paths
					   must (not) free ctx.ptr */
	asn_struct_ctx_t ctx;	/* Its parsing context */
} asn_struct_ctx_frame_t;

#define ASN_EXT_CTX_INLINE_FRAMES 8

typedef struct asn_struct_external_ctx_s {
	asn_struct_ctx_frame_t inline_frames[ASN_EXT_CTX_INLINE_FRAMES];
	/*
	 * Overflow past the inline frames: an array of POINTERS to individually
	 * allocated frames. Decoders hold asn_struct_ctx_t* across nested decode
	 * calls, so frames must never move when the array grows (a plain
	 * realloc'd array of frames left dangling ctx pointers — use-after-free
	 * found on the PKIX1 certificate, which needs >8 frames).
	 */
	asn_struct_ctx_frame_t **heap_frames;
	size_t frames_used;
	size_t heap_capacity;
} asn_struct_external_ctx_t;

/* Find or create (zeroed) the frame for (st, type_key). Returns 0 on failure. */
asn_struct_ctx_t *asn_ext_ctx_get(asn_struct_external_ctx_t *ext, void *st,
                                  const void *type_key);
/*
 * Release every frame's decoder scratch (ctx->ptr), free the heap overflow
 * and zero the whole arena. Call before a fresh decode into the same
 * structures; with preserve_partial_decoding, only after inspecting them.
 */
void asn_struct_external_ctx_reset(asn_struct_external_ctx_t *ext);

struct asn_codec_ctx_s;	/* Forward declaration */

/*
 * Fetch the parsing context of structure st. When ctx_offset is
 * ASN_CTX_OFFSET_EXTERNAL (-fno-ctx-members code, no embedded member), the
 * frame comes from the external arena carried in the codec context, keyed by
 * (st, type_key) — type_key (the type specifics pointer) discriminates nested
 * structures sharing the same base address. With a real offset the embedded
 * member at ctx_offset is always used (decoders that run through stack
 * temporary views rely on this); returns 0 for the sentinel without an arena
 * or for a null st.
 */
asn_struct_ctx_t *asn_get_struct_ctx(const struct asn_codec_ctx_s *opt_codec_ctx,
                                     void *st, unsigned ctx_offset,
                                     const void *type_key);
/*
 * Same, but marks the arena frame's ctx.ptr as a struct _stack chain (used by
 * the octet-string BER/CER decoders), so asn_struct_external_ctx_reset() frees
 * the whole chain, not just its head.
 */
asn_struct_ctx_t *asn_get_struct_ctx_stack(const struct asn_codec_ctx_s *opt_codec_ctx,
                                     void *st, unsigned ctx_offset,
                                     const void *type_key);
/*
 * Borrowed-static variants: the decoder will store a pointer into static
 * memory (a borrowed descriptor member table) in ctx.ptr as resume state,
 * so the arena frame is classed ASN_PTR_BORROWED_STATIC and the release
 * paths never free it (freeing a global is a crash, not a leak). With an
 * embedded ctx_offset the variants are equivalent to the plain ones. On an
 * existing arena frame the class is re-affirmed: the decoders that need
 * this variant never store owned scratch in the same frame.
 */
asn_struct_ctx_t *asn_get_struct_ctx_borrowed_static(const struct asn_codec_ctx_s *opt_codec_ctx,
                                     void *st, unsigned ctx_offset,
                                     const void *type_key);
/* Fresh-structure variant of the above, see the fresh variants below. */
asn_struct_ctx_t *asn_get_struct_ctx_borrowed_static_fresh(const struct asn_codec_ctx_s *opt_codec_ctx,
                                     void *st, unsigned ctx_offset,
                                     const void *type_key);
/*
 * Fresh-structure variants for the decode path that allocated st (or found
 * it absent) at the start of THIS decode call: any arena frame left behind
 * by a previous decode of a struct freed at the same address is released
 * and zeroed before use. With an embedded ctx_offset the fresh variants are
 * equivalent to the plain ones (the fresh CALLOC already zeroed the member);
 * only the external-arena path (ASN_CTX_OFFSET_EXTERNAL) is affected.
 * Decoders must use the plain variants on RC_WMORE resumes, where the
 * pre-existing frame IS the decode state.
 */
asn_struct_ctx_t *asn_get_struct_ctx_fresh(const struct asn_codec_ctx_s *opt_codec_ctx,
                                     void *st, unsigned ctx_offset,
                                     const void *type_key);
asn_struct_ctx_t *asn_get_struct_ctx_stack_fresh(const struct asn_codec_ctx_s *opt_codec_ctx,
                                     void *st, unsigned ctx_offset,
                                     const void *type_key);
/*
 * Release every arena frame whose structure instance lies inside
 * [st, st + struct_size). A container decoder calls this when it just
 * allocated st fresh: in default mode the fresh CALLOC also zeroes the
 * embedded _asn_ctx of every inline member, and this restores the same
 * invariant for -fno-ctx-members code, whose member state lives in the
 * external arena. Inert without an arena or with a null st. Must NOT be
 * called on RC_WMORE resumes, where member frames hold live state.
 */
void asn_struct_ctx_forget_range(const struct asn_codec_ctx_s *opt_codec_ctx,
                                 void *st, size_t struct_size);
#if !defined(ASN_DISABLE_BER_SUPPORT)
/* Free a struct _stack chain (defined in OCTET_STRING.h). */
void asn__free_decode_stack(void *stck);
#endif

/* True when ctx_offset is a usable embedded offset or the external sentinel. */
static inline int asn_ctx_offset_valid(unsigned struct_size, unsigned ctx_offset) {
	if(ctx_offset == ASN_CTX_OFFSET_EXTERNAL) return 1;
	return ctx_offset <= struct_size
	    && sizeof(asn_struct_ctx_t) <= struct_size - ctx_offset;
}

#if !defined(ASN_DISABLE_BER_SUPPORT)
#include <ber_decoder.h>  /* Basic Encoding Rules decoder */
#include <der_encoder.h>  /* Distinguished Encoding Rules encoder */
#else
typedef void (ber_type_decoder_f)(void);
typedef void (der_type_encoder_f)(void);
#endif  /* !defined(ASN_DISABLE_BER_SUPPORT) */

#if !defined(ASN_DISABLE_XER_SUPPORT)
#include <xer_decoder.h>  /* Decoder of XER (XML, text) */
#include <xer_encoder.h>  /* Encoder into XER (XML, text) */
#else
typedef void (xer_type_decoder_f)(void);
typedef void (xer_type_encoder_f)(void);
#endif  /* !defined(ASN_DISABLE_XER_SUPPORT) */

#if !defined(ASN_DISABLE_JER_SUPPORT)
#include <jer_decoder.h>  /* Decoder of JER (JSON, text) */
#include <jer_encoder.h>  /* Encoder into JER (JSON, text) */
#else
typedef void (jer_type_decoder_f)(void);
typedef void (jer_type_encoder_f)(void);
#endif  /* !defined(ASN_DISABLE_JER_SUPPORT) */

#if !defined(ASN_DISABLE_UPER_SUPPORT) || !defined(ASN_DISABLE_APER_SUPPORT)
#include <per_decoder.h>  /* Packet Encoding Rules decoder */
#include <per_encoder.h>  /* Packet Encoding Rules encoder */
#else
typedef void (per_type_decoder_f)(void);
typedef void (per_type_encoder_f)(void);
#endif  /* !defined(ASN_DISABLE_UPER_SUPPORT) || !defined(ASN_DISABLE_APER_SUPPORT) */

#include <constraints.h>  /* Subtype constraints support */

#if !defined(ASN_DISABLE_RFILL_SUPPORT)
#include <asn_random_fill.h>  /* Random structures support */
#else
typedef void (asn_random_fill_f)(void);
#endif  /* !defined(ASN_DISABLE_RFILL_SUPPORT) */

#if !defined(ASN_DISABLE_OER_SUPPORT)
#include <oer_decoder.h>  /* Octet Encoding Rules encoder */
#include <oer_encoder.h>  /* Octet Encoding Rules encoder */
#else
typedef void (oer_type_decoder_f)(void);
typedef void (oer_type_encoder_f)(void);
#endif  /* !defined(ASN_DISABLE_OER_SUPPORT) */

#if !defined(ASN_DISABLE_CBOR_SUPPORT)
#include <cbor_decoder.h>  /* Decoder of CBOR (binary) */
#include <cbor_encoder.h>  /* Encoder into CBOR (binary) */
#else
typedef void (cbor_type_decoder_f)(void);
typedef void (cbor_type_encoder_f)(void);
#endif  /* !defined(ASN_DISABLE_CBOR_SUPPORT) */

/*
 * Free the structure according to its specification.
 * Use one of ASN_STRUCT_{FREE,RESET,CONTENTS_ONLY} macros instead.
 * Do not use directly.
 */
enum asn_struct_free_method {
    ASFM_FREE_EVERYTHING,   /* free(struct_ptr) and underlying members */
    ASFM_FREE_UNDERLYING,   /* free underlying members */
    ASFM_FREE_UNDERLYING_AND_RESET   /* FREE_UNDERLYING + memset(0) */
};
typedef void (asn_struct_free_f)(
		const struct asn_TYPE_descriptor_s *type_descriptor,
		void *struct_ptr, enum asn_struct_free_method);

/*
 * Free the structure including freeing the memory pointed to by ptr itself.
 */
#define ASN_STRUCT_FREE(asn_DEF, ptr) \
    (asn_DEF).op->free_struct(&(asn_DEF), (ptr), ASFM_FREE_EVERYTHING)

/*
 * Free the memory used by the members of the structure without freeing the
 * the structure pointer itself.
 * ZERO-OUT the structure to the safe clean state.
 * (Retaining the pointer may be useful in case the structure is allocated
 *  statically or arranged on the stack, yet its elements are dynamic.)
 */
#define ASN_STRUCT_RESET(asn_DEF, ptr) \
    (asn_DEF).op->free_struct(&(asn_DEF), (ptr), ASFM_FREE_UNDERLYING_AND_RESET)

/*
 * Free memory used by the members of the structure without freeing
 * the structure pointer itself.
 * (Retaining the pointer may be useful in case the structure is allocated
 *  statically or arranged on the stack, yet its elements are dynamic.)
 * AVOID using it in the application code;
 * Use a safer ASN_STRUCT_RESET() instead.
 */
#define ASN_STRUCT_FREE_CONTENTS_ONLY(asn_DEF, ptr) \
    (asn_DEF).op->free_struct(&(asn_DEF), (ptr), ASFM_FREE_UNDERLYING)

/*
 * Variants of ASN_STRUCT_FREE / ASN_STRUCT_RESET for code generated with
 * -fno-ctx-members: also release the structure's frame in the external
 * decode context ext (which may be 0 if no decode is in progress).
 */
#define ASN_STRUCT_FREE_CTX(asn_DEF, ptr, ext) do { \
    (asn_DEF).op->free_struct(&(asn_DEF), (ptr), ASFM_FREE_EVERYTHING); \
    asn_struct_external_ctx_reset((ext)); \
} while(0)

#define ASN_STRUCT_RESET_CTX(asn_DEF, ptr, ext) do { \
    (asn_DEF).op->free_struct(&(asn_DEF), (ptr), ASFM_FREE_UNDERLYING_AND_RESET); \
    asn_struct_external_ctx_reset((ext)); \
} while(0)

/*
 * Print the structure according to its specification.
 */
typedef int(asn_struct_print_f)(
    const struct asn_TYPE_descriptor_s *type_descriptor,
    const void *struct_ptr,
    int level, /* Indentation level */
    asn_app_consume_bytes_f *callback, void *app_key);

/*
 * Compare two structs between each other.
 * Returns <0 if struct_A is "smaller" than struct_B, >0 if "greater",
 * and =0 if "equal to", for some type-specific, stable definition of
 * "smaller", "greater" and "equal to".
 */
typedef int (asn_struct_compare_f)(
		const struct asn_TYPE_descriptor_s *type_descriptor,
		const void *struct_A,
		const void *struct_B);

/*
 * Copies struct B into struct A.
 * Allocates memory for struct A, if necessary.
 */
typedef int (asn_struct_copy_f)(
		const struct asn_TYPE_descriptor_s *type_descriptor,
		void **struct_A,
		const void *struct_B
        );

/*
 * Return the outmost tag of the type.
 * If the type is untagged CHOICE, the dynamic operation is performed.
 * NOTE: This function pointer type is only useful internally.
 * Do not use it in your application.
 */
typedef ber_tlv_tag_t (asn_outmost_tag_f)(
		const struct asn_TYPE_descriptor_s *type_descriptor,
		const void *struct_ptr, int tag_mode, ber_tlv_tag_t tag);
/* The instance of the above function type; used internally. */
asn_outmost_tag_f asn_TYPE_outmost_tag;

/*
 * Fetch the desired type of the Open Type based on the
 * Information Object Set driven constraints.
 */
typedef struct asn_type_selector_result_s {
    const struct asn_TYPE_descriptor_s *type_descriptor; /* Type encoded. */
    unsigned presence_index; /* Associated choice variant. */
} asn_type_selector_result_t;
typedef asn_type_selector_result_t(asn_type_selector_f)(
    const struct asn_TYPE_descriptor_s *parent_type_descriptor,
    const void *parent_structure_ptr);

/*
 * Generalized functions for dealing with the speciic type.
 * May be directly invoked by applications.
 */
typedef struct asn_TYPE_operation_s {
    asn_type_kind_t kind;   /* The kind/category of this type */
    asn_struct_free_f *free_struct;     /* Free the structure */
    asn_struct_print_f *print_struct;   /* Human readable output */
    asn_struct_compare_f *compare_struct; /* Compare two structures */
    asn_struct_copy_f *copy_struct;       /* Copy method */
    ber_type_decoder_f *ber_decoder;      /* Generic BER decoder */
    der_type_encoder_f *der_encoder;      /* Canonical DER encoder */
    xer_type_decoder_f *xer_decoder;      /* Generic XER decoder */
    xer_type_encoder_f *xer_encoder;      /* [Canonical] XER encoder */
    jer_type_decoder_f *jer_decoder;      /* Generic JER encoder */
    jer_type_encoder_f *jer_encoder;      /* Generic JER encoder */
    oer_type_decoder_f *oer_decoder;      /* Generic OER decoder */
    oer_type_encoder_f *oer_encoder;      /* Canonical OER encoder */
    per_type_decoder_f *uper_decoder;     /* Unaligned PER decoder */
    per_type_encoder_f *uper_encoder;     /* Unaligned PER encoder */
    per_type_decoder_f *aper_decoder;     /* Aligned PER decoder */
    per_type_encoder_f *aper_encoder;     /* Aligned PER encoder */
    asn_random_fill_f *random_fill;       /* Initialize with a random value */
    asn_outmost_tag_f *outmost_tag;       /* <optional, internal> */
    cbor_type_decoder_f *cbor_decoder;    /* Generic CBOR decoder */
    cbor_type_encoder_f *cbor_encoder;    /* Canonical CBOR encoder */
} asn_TYPE_operation_t;

/*
 * A constraints tuple specifying both the OER and PER constraints.
 */
typedef struct asn_encoding_constraints_s {
#if !defined(ASN_DISABLE_OER_SUPPORT)
    const struct asn_oer_constraints_s *oer_constraints;
#endif  /* !defined(ASN_DISABLE_OER_SUPPORT) */
#if !defined(ASN_DISABLE_UPER_SUPPORT) || !defined(ASN_DISABLE_APER_SUPPORT)
    const struct asn_per_constraints_s *per_constraints;
#endif  /* !defined(ASN_DISABLE_UPER_SUPPORT) || !defined(ASN_DISABLE_APER_SUPPORT) */
#if !defined(ASN_DISABLE_JER_SUPPORT)
    const struct asn_jer_constraints_s *jer_constraints;
#endif  /* !defined(ASN_DISABLE_JER_SUPPORT) */
    asn_constr_check_f *general_constraints;
    const struct asn_TYPE_descriptor_s *contained_type;
} asn_encoding_constraints_t;

/*
 * The definitive description of the destination language's structure.
 */
typedef struct asn_TYPE_descriptor_s {
    const char *name;       /* A name of the ASN.1 type. "" in some cases. */
    const char *xml_tag;    /* Name used in XML tag */

    /*
     * Generalized functions for dealing with the specific type.
     * May be directly invoked by applications.
     */
    asn_TYPE_operation_t *op;

    /***********************************************************************
     * Internally useful members. Not to be used by applications directly. *
     **********************************************************************/

    /*
     * Tags that are expected to occur.
     */
    const ber_tlv_tag_t *tags;      /* Effective tags sequence for this type */
    unsigned tags_count;            /* Number of tags which are expected */
    const ber_tlv_tag_t *all_tags;  /* Every tag for BER/containment */
    unsigned all_tags_count;        /* Number of tags */

    /* OER, PER, and general constraints */
    asn_encoding_constraints_t encoding_constraints;

    /*
     * An ASN.1 production type members (members of SEQUENCE, SET, CHOICE).
     */
    struct asn_TYPE_member_s *elements;
    unsigned elements_count;

    /*
     * Additional information describing the type, used by appropriate
     * functions above.
     */
    const void *specifics;

} asn_TYPE_descriptor_t;

/*
 * This type describes an element of the constructed type,
 * i.e. SEQUENCE, SET, CHOICE, etc.
 */
  enum asn_TYPE_flags_e {
    ATF_NOFLAGS,
    ATF_POINTER = 0x01,   /* Represented by the pointer */
    ATF_OPEN_TYPE = 0x02, /* Open Type */
    ATF_ANY_TYPE = 0x04,  /* ANY type (deprecated!) */
    ATF_EXTENSION_GROUP = 0x08, /* Synthetic flat-wire extension group */
    ATF_OPEN_TYPE_UNKNOWN = 0x10 /* Opaque APER alternative for an extensible IOC */
  };
typedef struct asn_TYPE_member_s {
    enum asn_TYPE_flags_e flags; /* Element's presentation flags */
    unsigned optional;      /* Following optional members, including current */
    unsigned memb_offset;   /* Offset of the element */
    ber_tlv_tag_t tag;      /* Outmost (most immediate) tag */
    int tag_mode;           /* IMPLICIT/no/EXPLICIT tag at current level */
    asn_TYPE_descriptor_t *type;            /* Member type descriptor */
    asn_type_selector_f *type_selector;     /* IoS runtime type selector */
    asn_encoding_constraints_t encoding_constraints;
    int (*default_value_cmp)(const void *sptr); /* Compare DEFAULT <value> */
    int (*default_value_set)(void **sptr);      /* Set DEFAULT <value> */
    const char *name; /* ASN.1 identifier of the element */
} asn_TYPE_member_t;

/*
 * BER tag to element number mapping.
 */
typedef struct asn_TYPE_tag2member_s {
    ber_tlv_tag_t el_tag;   /* Outmost tag of the member */
    unsigned el_no;         /* Index of the associated member, base 0 */
    int toff_first;         /* First occurrence of the el_tag, relative */
    int toff_last;          /* Last occurrence of the el_tag, relative */
} asn_TYPE_tag2member_t;

/*
 * This function prints out the contents of the target language's structure
 * (struct_ptr) into the file pointer (stream) in human readable form.
 * RETURN VALUES:
 * 	 0: The structure is printed.
 * 	-1: Problem dumping the structure.
 * (See also xer_fprint() in xer_encoder.h)
 */
int asn_fprint(FILE *stream, /* Destination stream descriptor */
               const asn_TYPE_descriptor_t *td, /* ASN.1 type descriptor */
               const void *struct_ptr);         /* Structure to be printed */

/*
 * Copies a source structure (struct_src) into destination structure 
 * (struct_dst). Allocates memory for the destination structure, if necessary.
 * RETURN VALUES:
 *   0: Copy OK.
 * 	-1: Problem copying the structure.
 */
int asn_copy(const asn_TYPE_descriptor_t *td, /* ASN.1 type descriptor */
             void **struct_dst,               /* Structure to be populated */
             const void *struct_src);         /* Structure to be copied */

#ifdef __cplusplus
}
#endif

#endif	/* _CONSTR_TYPE_H_ */

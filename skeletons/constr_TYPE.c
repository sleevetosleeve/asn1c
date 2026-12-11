/*-
 * Copyright (c) 2003, 2004 Lev Walkin <vlm@lionet.info>. All rights reserved.
 * Redistribution and modifications are permitted subject to BSD license.
 */
#include <asn_internal.h>
#include <constr_TYPE.h>
#include <asn_application.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>

/*
 * Version of the ASN.1 infrastructure shipped with compiler.
 */
int get_asn1c_environment_version(void) { return ASN1C_ENVIRONMENT_VERSION; }

/*
 * External decode context arena (see constr_TYPE.h). One arena per top-level
 * decode operation; frames are keyed by the structure instance address so
 * that RC_WMORE resumes find the same frame again.
 */
static asn_struct_ctx_t *asn_ext_ctx_get2(asn_struct_external_ctx_t *ext, void *st,
                                  const void *type_key, int ptr_class) {
	size_t i;
	if(!ext || !st) return 0;
	for(i = 0; i < ext->frames_used && i < ASN_EXT_CTX_INLINE_FRAMES; i++)
		if(ext->inline_frames[i].st == st
		   && ext->inline_frames[i].type_key == type_key)
			return &ext->inline_frames[i].ctx;
	if(ext->frames_used > ASN_EXT_CTX_INLINE_FRAMES)
		for(i = ASN_EXT_CTX_INLINE_FRAMES; i < ext->frames_used; i++)
			if(ext->heap_frames[i - ASN_EXT_CTX_INLINE_FRAMES]->st == st
			   && ext->heap_frames[i - ASN_EXT_CTX_INLINE_FRAMES]->type_key == type_key)
				return &ext->heap_frames[i - ASN_EXT_CTX_INLINE_FRAMES]->ctx;
	if(ext->frames_used < ASN_EXT_CTX_INLINE_FRAMES) {
		asn_struct_ctx_frame_t *f = &ext->inline_frames[ext->frames_used++];
		f->st = st;
		f->type_key = type_key;
		f->ptr_class = (unsigned char)ptr_class;
		memset(&f->ctx, 0, sizeof(f->ctx));
		return &f->ctx;
	}
	if(ext->frames_used - ASN_EXT_CTX_INLINE_FRAMES >= ext->heap_capacity) {
		size_t ncap = ext->heap_capacity ? ext->heap_capacity * 2 : 8;
		asn_struct_ctx_frame_t **nf = (asn_struct_ctx_frame_t **)
			REALLOC(ext->heap_frames, ncap * sizeof(*nf));
		if(!nf) return 0;
		ext->heap_frames = nf;
		ext->heap_capacity = ncap;
	}
	{
		/*
		 * Allocate the frame itself individually: growing heap_frames above
		 * may realloc the pointer array, but existing frame addresses (and
		 * the asn_struct_ctx_t* decoders hold across nested calls) stay
		 * valid for the lifetime of the arena.
		 */
		asn_struct_ctx_frame_t *f = (asn_struct_ctx_frame_t *)
			CALLOC(1, sizeof(*f));
		if(!f) return 0;
		f->st = st;
		f->type_key = type_key;
		f->ptr_class = (unsigned char)ptr_class;
		ext->heap_frames[ext->frames_used - ASN_EXT_CTX_INLINE_FRAMES] = f;
		ext->frames_used++;
		return &f->ctx;
	}
}

asn_struct_ctx_t *asn_ext_ctx_get(asn_struct_external_ctx_t *ext, void *st,
                                  const void *type_key) {
	return asn_ext_ctx_get2(ext, st, type_key, 0);
}

static void
asn__free_frame_ptr(asn_struct_ctx_frame_t *f) {
#if !defined(ASN_DISABLE_BER_SUPPORT)
	switch(f->ptr_class) {
	case ASN_PTR_OWNED_STACKCHAIN:
		asn__free_decode_stack(f->ctx.ptr);
		return;
	case ASN_PTR_BORROWED_STATIC:
	case ASN_PTR_BORROWED_STACK_UNSAVED:
		/* Not owned by the context: freeing it would free a global
		 * or a dead stack frame. Just drop the pointer. */
		return;
	}
#endif
	FREEMEM(f->ctx.ptr);
}

/*
 * Find the frame for (st, type_key) in the arena, or 0. The frame may live
 * in the inline array or in the heap overflow; heap_frames has holes only
 * below frames_used while freeing is only done by the whole-arena reset,
 * so the two ranges cover exactly the live frames.
 */
static asn_struct_ctx_frame_t *
asn_ext_ctx_find_frame(asn_struct_external_ctx_t *ext, void *st,
                      const void *type_key) {
	size_t i;
	if(!ext) return 0;
	for(i = 0; i < ext->frames_used && i < ASN_EXT_CTX_INLINE_FRAMES; i++)
		if(ext->inline_frames[i].st == st
		   && ext->inline_frames[i].type_key == type_key)
			return &ext->inline_frames[i];
	if(ext->frames_used > ASN_EXT_CTX_INLINE_FRAMES)
		for(i = ASN_EXT_CTX_INLINE_FRAMES; i < ext->frames_used; i++) {
			asn_struct_ctx_frame_t *f =
				ext->heap_frames[i - ASN_EXT_CTX_INLINE_FRAMES];
			if(f->st == st && f->type_key == type_key) return f;
		}
	return 0;
}

/*
 * Like asn_ext_ctx_get2, but also re-affirms ptr_class on an existing frame.
 * Used by the borrowed-static getters: the decoders that store borrowed
 * pointers never store owned scratch in the same frame, so restating the
 * class is safe and keeps plain getter resumes untouched.
 */
static asn_struct_ctx_t *
asn_ext_ctx_get_class(asn_struct_external_ctx_t *ext, void *st,
                      const void *type_key, int ptr_class) {
	asn_struct_ctx_frame_t *f;
	if(!ext || !st) return 0;
	f = asn_ext_ctx_find_frame(ext, st, type_key);
	if(f) {
		f->ptr_class = (unsigned char)ptr_class;
		return &f->ctx;
	}
	return asn_ext_ctx_get2(ext, st, type_key, ptr_class);
}

/*
 * Fresh-structure lookup: the caller guarantees st was allocated (or
 * equivalently zeroed) at the start of this decode call, so a frame left
 * behind by an earlier decode of a struct freed at this address carries no
 * resumable state — release its scratch and zero it. Frames of other
 * structures (a possibly in-progress outer decode sharing the arena) are
 * left untouched. Returns 0 on failure.
 */
static asn_struct_ctx_t *
asn_ext_ctx_get_fresh(asn_struct_external_ctx_t *ext, void *st,
                     const void *type_key, int ptr_class) {
	asn_struct_ctx_frame_t *f;
	if(!ext || !st) return 0;
	f = asn_ext_ctx_find_frame(ext, st, type_key);
	if(f) {
		asn__free_frame_ptr(f);
		memset(&f->ctx, 0, sizeof(f->ctx));
		f->ptr_class = (unsigned char)ptr_class;
		return &f->ctx;
	}
	return asn_ext_ctx_get2(ext, st, type_key, ptr_class);
}

void
asn_struct_ctx_forget_range(const asn_codec_ctx_t *opt_codec_ctx, void *st,
                           size_t struct_size) {
	asn_struct_external_ctx_t *ext;
	size_t i;
	if(!opt_codec_ctx || !st) return;
	ext = (asn_struct_external_ctx_t *)opt_codec_ctx->ext_struct_ctx;
	if(!ext) return;
	for(i = 0; i < ext->frames_used && i < ASN_EXT_CTX_INLINE_FRAMES; i++) {
		asn_struct_ctx_frame_t *f = &ext->inline_frames[i];
		if((char *)f->st >= (char *)st
		&& (char *)f->st < (char *)st + struct_size) {
			asn__free_frame_ptr(f);
			memset(&f->ctx, 0, sizeof(f->ctx));
		}
	}
	if(ext->frames_used > ASN_EXT_CTX_INLINE_FRAMES)
		for(i = ASN_EXT_CTX_INLINE_FRAMES; i < ext->frames_used; i++) {
			asn_struct_ctx_frame_t *f =
				ext->heap_frames[i - ASN_EXT_CTX_INLINE_FRAMES];
			if((char *)f->st >= (char *)st
			&& (char *)f->st < (char *)st + struct_size) {
				asn__free_frame_ptr(f);
				memset(&f->ctx, 0, sizeof(f->ctx));
			}
		}
}

void asn_struct_external_ctx_reset(asn_struct_external_ctx_t *ext) {
	size_t i;
	if(!ext) return;
	for(i = 0; i < ext->frames_used && i < ASN_EXT_CTX_INLINE_FRAMES; i++)
		asn__free_frame_ptr(&ext->inline_frames[i]);
	if(ext->frames_used > ASN_EXT_CTX_INLINE_FRAMES)
		for(i = ASN_EXT_CTX_INLINE_FRAMES; i < ext->frames_used; i++) {
			asn_struct_ctx_frame_t *f =
				ext->heap_frames[i - ASN_EXT_CTX_INLINE_FRAMES];
			asn__free_frame_ptr(f);
			FREEMEM(f);
		}
	FREEMEM(ext->heap_frames);
	memset(ext, 0, sizeof(*ext));
}

asn_struct_ctx_t *asn_get_struct_ctx(const asn_codec_ctx_t *opt_codec_ctx,
                                     void *st, unsigned ctx_offset,
                                     const void *type_key) {
	/*
	 * The arena is used only when there is no embedded member to use
	 * (ctx_offset == ASN_CTX_OFFSET_EXTERNAL, i.e. -fno-ctx-members code).
	 * With a real offset the embedded member is always authoritative: some
	 * decoders (ANY text/JER/XER paths) decode through stack-temporary view
	 * structs whose address and specifics are reused across sequential
	 * values, so an arena keyed on them would collide; the embedded member
	 * is shuttled by those paths instead.
	 */
	if(ctx_offset == ASN_CTX_OFFSET_EXTERNAL) {
		if(opt_codec_ctx && opt_codec_ctx->ext_struct_ctx)
			return asn_ext_ctx_get(
				(asn_struct_external_ctx_t *)opt_codec_ctx->ext_struct_ctx,
				st, type_key);
		return 0;
	}
	if(!st) return 0;
	return (asn_struct_ctx_t *)((char *)st + ctx_offset);
}

asn_struct_ctx_t *asn_get_struct_ctx_stack(const asn_codec_ctx_t *opt_codec_ctx,
                                     void *st, unsigned ctx_offset,
                                     const void *type_key) {
	if(ctx_offset == ASN_CTX_OFFSET_EXTERNAL) {
		if(opt_codec_ctx && opt_codec_ctx->ext_struct_ctx)
			return asn_ext_ctx_get2(
				(asn_struct_external_ctx_t *)opt_codec_ctx->ext_struct_ctx,
				st, type_key, ASN_PTR_OWNED_STACKCHAIN);
		return 0;
	}
	if(!st) return 0;
	return (asn_struct_ctx_t *)((char *)st + ctx_offset);
}

asn_struct_ctx_t *asn_get_struct_ctx_borrowed_static(const asn_codec_ctx_t *opt_codec_ctx,
                                     void *st, unsigned ctx_offset,
                                     const void *type_key) {
	if(ctx_offset == ASN_CTX_OFFSET_EXTERNAL) {
		if(opt_codec_ctx && opt_codec_ctx->ext_struct_ctx)
			return asn_ext_ctx_get_class(
				(asn_struct_external_ctx_t *)opt_codec_ctx->ext_struct_ctx,
				st, type_key, ASN_PTR_BORROWED_STATIC);
		return 0;
	}
	if(!st) return 0;
	return (asn_struct_ctx_t *)((char *)st + ctx_offset);
}

asn_struct_ctx_t *asn_get_struct_ctx_borrowed_static_fresh(const asn_codec_ctx_t *opt_codec_ctx,
                                     void *st, unsigned ctx_offset,
                                     const void *type_key) {
	if(ctx_offset == ASN_CTX_OFFSET_EXTERNAL) {
		if(opt_codec_ctx && opt_codec_ctx->ext_struct_ctx)
			return asn_ext_ctx_get_fresh(
				(asn_struct_external_ctx_t *)opt_codec_ctx->ext_struct_ctx,
				st, type_key, ASN_PTR_BORROWED_STATIC);
		return 0;
	}
	if(!st) return 0;
	return (asn_struct_ctx_t *)((char *)st + ctx_offset);
}

asn_struct_ctx_t *asn_get_struct_ctx_fresh(const asn_codec_ctx_t *opt_codec_ctx,
                                     void *st, unsigned ctx_offset,
                                     const void *type_key) {
	if(ctx_offset == ASN_CTX_OFFSET_EXTERNAL) {
		if(opt_codec_ctx && opt_codec_ctx->ext_struct_ctx)
			return asn_ext_ctx_get_fresh(
				(asn_struct_external_ctx_t *)opt_codec_ctx->ext_struct_ctx,
				st, type_key, ASN_PTR_OWNED_HEAP);
		return 0;
	}
	if(!st) return 0;
	return (asn_struct_ctx_t *)((char *)st + ctx_offset);
}

asn_struct_ctx_t *asn_get_struct_ctx_stack_fresh(const asn_codec_ctx_t *opt_codec_ctx,
                                     void *st, unsigned ctx_offset,
                                     const void *type_key) {
	if(ctx_offset == ASN_CTX_OFFSET_EXTERNAL) {
		if(opt_codec_ctx && opt_codec_ctx->ext_struct_ctx)
			return asn_ext_ctx_get_fresh(
				(asn_struct_external_ctx_t *)opt_codec_ctx->ext_struct_ctx,
				st, type_key, ASN_PTR_OWNED_STACKCHAIN);
		return 0;
	}
	if(!st) return 0;
	return (asn_struct_ctx_t *)((char *)st + ctx_offset);
}

static asn_app_consume_bytes_f _print2fp;

/*
 * Return the outmost tag of the type.
 */
ber_tlv_tag_t
asn_TYPE_outmost_tag(const asn_TYPE_descriptor_t *type_descriptor,
		const void *struct_ptr, int tag_mode, ber_tlv_tag_t tag) {

	if(tag_mode)
		return tag;

	if(type_descriptor->tags_count)
		return type_descriptor->tags[0];

	return type_descriptor->op->outmost_tag(type_descriptor, struct_ptr, 0, 0);
}

/*
 * Print the target language's structure in human readable form.
 */
int
asn_fprint(FILE *stream, const asn_TYPE_descriptor_t *td,
           const void *struct_ptr) {
    if(!stream) stream = stdout;
    if(!td || !struct_ptr) {
        errno = EINVAL;
        return -1;
	}

	/* Invoke type-specific printer */
    if(td->op->print_struct(td, struct_ptr, 1, _print2fp, stream)) {
        return -1;
    }

    /* Terminate the output */
    if(_print2fp("\n", 1, stream)) {
        return -1;
    }

    return fflush(stream);
}

/*
 * Copy a structuture.
 */
int
asn_copy(const asn_TYPE_descriptor_t *td,
         void **struct_dst, const void *struct_src) {

    if(!td || !struct_dst || !struct_src) {
        errno = EINVAL;
        return -1;
    }

    if(!td->op) {
        errno = ENOSYS;
        return -1;
    }
    
    return td->op->copy_struct(td, struct_dst, struct_src);
}

/* Dump the data into the specified stdio stream */
static int
_print2fp(const void *buffer, size_t size, void *app_key) {
	FILE *stream = (FILE *)app_key;

	if(fwrite(buffer, 1, size, stream) != size)
		return -1;

	return 0;
}


/*
 * Some compilers do not support variable args macros.
 * This function is a replacement of ASN_DEBUG() macro.
 */
void CC_PRINTFLIKE(1, 2) ASN_DEBUG_f(const char *fmt, ...);
void ASN_DEBUG_f(const char *fmt, ...) {
	va_list ap;
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	fprintf(stderr, "\n");
	va_end(ap);
}

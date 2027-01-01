/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
/*
 * The names user space calls of Apple's cryptography library, and nothing else of it: Apple
 * publishes that library for reading only. lib/random.c gives the random numbers, and lib/digest.c
 * the digests. The names and the shape below were read off the calls in Libc, libmalloc, dyld and
 * CommonCrypto-600035's lib/CommonDigest.c and lib/ccGlobals.c, and not off that library's own
 * headers, which were not opened.
 *
 * A digest under way is held in pieces, as CommonDigest.c copies them in and out of the public
 * CC_MD5_CTX and its kin: the hash state (state_size bytes), then the data not yet taken in
 * (block_size bytes), then how many bits have been taken in, then how many bytes of the data are
 * held. state_size is the hash state alone: CommonDigest.c copies that many bytes from
 * initial_state into a CC_SHA256_CTX, whose hash is 32 bytes.
 */
#include <stddef.h>
#include <stdint.h>

struct ccdigest_state {
	uint64_t word;
};
typedef struct ccdigest_state *ccdigest_state_t;

struct ccdigest_info {
	size_t output_size;
	/* The hash state, in bytes. */
	size_t state_size;
	/* How much of the data is taken in at once, in bytes. */
	size_t block_size;
	size_t oid_size;
	const uint8_t *oid;
	/* The hash state a digest starts from, state_size bytes. */
	const void *initial_state;
	/* Takes whole blocks into a hash state of state_size bytes. */
	void (*compress)(ccdigest_state_t state, unsigned long blocks, const void *data);
	/*
	 * What is behind the pieces, which callers do not see. A digest with a compress runs on the
	 * pieces themselves, and the rest of this is nothing. One without is OpenSSL's own context,
	 * made from the pieces, run, and taken back into them: its size, and how it is made and run.
	 */
	size_t context_size;
	void (*pack)(const struct ccdigest_info *info, void *context, const void *state);
	void (*unpack)(const struct ccdigest_info *info, void *state, const void *context);
	int (*init)(const struct ccdigest_info *info, void *context);
	int (*update)(void *context, const void *data, size_t size);
	int (*final)(const struct ccdigest_info *info, unsigned char *digest, void *context);
	/* Whether the length and the digest are written little-endian first, as the MD family does. */
	int little_endian;
};

struct ccdigest_ctx {
	uint64_t word;
};
typedef struct ccdigest_ctx *ccdigest_ctx_t;

#define ccdigest_state_u8(info, state) ((uint8_t *)(state))
#define ccdigest_data(info, state) \
	(ccdigest_state_u8(info, state) + (((info)->state_size + 7) & ~(size_t)7))
#define ccdigest_nbits(info, state) \
	(*(uint64_t *)(ccdigest_data(info, state) + (info)->block_size))
#define ccdigest_num(info, state) \
	(*(uint32_t *)((uint8_t *)&ccdigest_nbits(info, state) + sizeof(uint64_t)))
#define ccdigest_di_size(info) \
	((((info)->state_size + 7) & ~(size_t)7) + (info)->block_size + 16)
#define ccdigest_di_decl(info, name) \
	struct ccdigest_ctx name[(ccdigest_di_size(info) + sizeof(struct ccdigest_ctx) - 1) / \
		sizeof(struct ccdigest_ctx)]
#define ccdigest_di_clear(info, name) ccdigest_clear((info), (name))

#ifdef __cplusplus
extern "C" {
#endif
void ccdigest_init(const struct ccdigest_info *info, ccdigest_ctx_t state);
void ccdigest_update(const struct ccdigest_info *info, ccdigest_ctx_t state, size_t size,
	const void *data);
void ccdigest_final(const struct ccdigest_info *info, ccdigest_ctx_t state, unsigned char *digest);
void ccdigest_clear(const struct ccdigest_info *info, ccdigest_ctx_t state);
void ccdigest(const struct ccdigest_info *info, size_t size, const void *data,
	unsigned char *digest);
#ifdef __cplusplus
}
#endif

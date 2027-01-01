// SPDX-License-Identifier: Apache-2.0
// The SHA-3 digests CommonCrypto asks Apple's cryptography library for, by OpenSSL's Keccak
// (crypto/sha/keccak1600.c and crypto/sha/sha3.c), in the same way as digest.c. The ccdigest
// functions that run them are in digest.c, which this file is linked with. It is a file of its own
// because nothing else here needs Keccak yet, and dyld's copy of digest.c should not grow it.
#include <corecrypto/ccsha3.h>
#include <internal/sha3.h>
#include <string.h>

#include "digest.h"

/* As in digest.c: the name each is known by. Each starts from a state of nothing. */
static const uint8_t ccsha3_initial[200] = { 0 };
static const uint8_t ccsha3_224_oid[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x07 };
static const uint8_t ccsha3_256_oid[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x08 };
static const uint8_t ccsha3_384_oid[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x09 };
static const uint8_t ccsha3_512_oid[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0a };

/*
 * Keccak is held as its state of 200 bytes, the data not yet taken in, and how many bytes of it
 * are held. How much is taken in at once and how much comes out follow from the digest asked for,
 * and the byte that ends the data is SHA-3's.
 */
static void ccsha3_pack(const struct ccdigest_info *info, void *made, const void *state)
{
	KECCAK1600_CTX *context = made;

	memset(context, 0, sizeof(*context));
	memcpy(context->A, ccdigest_state_u8(info, state), sizeof(context->A));
	memcpy(context->buf, ccdigest_data(info, state), info->block_size);
	context->block_size = info->block_size;
	context->md_size = info->output_size;
	context->bufsz = ccdigest_num(info, state);
	context->pad = 0x06;
}

static void ccsha3_unpack(const struct ccdigest_info *info, void *state, const void *made)
{
	const KECCAK1600_CTX *context = made;

	memset(state, 0, ccdigest_di_size(info));
	memcpy(ccdigest_state_u8(info, state), context->A, sizeof(context->A));
	memcpy(ccdigest_data(info, state), context->buf, info->block_size);
	ccdigest_num(info, state) = (uint32_t)context->bufsz;
}

static int ccsha3_init(const struct ccdigest_info *info, void *context)
{
	return ossl_sha3_init(context, 0x06, info->output_size * 8);
}

static int ccsha3_update(void *context, const void *data, size_t size)
{
	return ossl_sha3_update(context, data, size);
}

static int ccsha3_final(const struct ccdigest_info *info, unsigned char *digest, void *context)
{
	return ossl_sha3_final(context, digest, info->output_size);
}

#define SHA3(name, output, oid) \
	const struct ccdigest_info *name##_di(void) \
	{ \
		static const struct ccdigest_info it = { \
			output, sizeof(ccsha3_initial), (1600 - 16 * output) / 8, sizeof(oid), oid, \
			ccsha3_initial, NULL, sizeof(KECCAK1600_CTX), ccsha3_pack, ccsha3_unpack, \
			ccsha3_init, ccsha3_update, ccsha3_final, 0 }; \
		return &it; \
	}

SHA3(ccsha3_224, CCSHA3_224_OUTPUT_SIZE, ccsha3_224_oid)
SHA3(ccsha3_256, CCSHA3_256_OUTPUT_SIZE, ccsha3_256_oid)
SHA3(ccsha3_384, CCSHA3_384_OUTPUT_SIZE, ccsha3_384_oid)
SHA3(ccsha3_512, CCSHA3_512_OUTPUT_SIZE, ccsha3_512_oid)

// SPDX-License-Identifier: Apache-2.0
// The digests user space asks Apple's cryptography library for, by OpenSSL. libmalloc asks for one at
// the start of every program on ARM, and dyld for those of a code signature. dyld has a copy of its own
// and no libSystem: OpenSSL's files and this one call nothing but memcpy(3) and memset(3).
#include <corecrypto/ccsha1.h>
#include <corecrypto/ccsha2.h>
#include <openssl/crypto.h>
#include <openssl/sha.h>
#include <string.h>

#include "digest.h"

/*
 * The hash each digest starts from, and the name it is known by, as the standards that define them
 * give both. CommonCrypto copies the first into a public context and compares the second, so both
 * have to be the real ones.
 */
static const uint32_t ccsha1_initial[5] = {
	0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0 };
static const uint8_t ccsha1_oid[] = { 0x2b, 0x0e, 0x03, 0x02, 0x1a };
static const uint32_t ccsha224_initial[8] = {
	0xc1059ed8, 0x367cd507, 0x3070dd17, 0xf70e5939,
	0xffc00b31, 0x68581511, 0x64f98fa7, 0xbefa4fa4 };
static const uint8_t ccsha224_oid[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x04 };
static const uint32_t ccsha256_initial[8] = {
	0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
	0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };
static const uint8_t ccsha256_oid[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01 };
static const uint64_t ccsha384_initial[8] = {
	0xcbbb9d5dc1059ed8, 0x629a292a367cd507, 0x9159015a3070dd17, 0x152fecd8f70e5939,
	0x67332667ffc00b31, 0x8eb44a8768581511, 0xdb0c2e0d64f98fa7, 0x47b5481dbefa4fa4 };
static const uint8_t ccsha384_oid[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02 };
static const uint64_t ccsha512_initial[8] = {
	0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
	0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179 };
static const uint8_t ccsha512_oid[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03 };

DIGEST(ccsha1, SHA1_Transform, SHA_CTX, CCSHA1_OUTPUT_SIZE, sizeof(ccsha1_initial), SHA_CBLOCK,
	ccsha1_oid, ccsha1_initial, 0)
DIGEST(ccsha224, SHA256_Transform, SHA256_CTX, CCSHA224_OUTPUT_SIZE, sizeof(ccsha224_initial),
	SHA256_CBLOCK, ccsha224_oid, ccsha224_initial, 0)
DIGEST(ccsha256, SHA256_Transform, SHA256_CTX, CCSHA256_OUTPUT_SIZE, sizeof(ccsha256_initial),
	SHA256_CBLOCK, ccsha256_oid, ccsha256_initial, 0)
DIGEST(ccsha384, SHA512_Transform, SHA512_CTX, CCSHA384_OUTPUT_SIZE, sizeof(ccsha384_initial),
	SHA512_CBLOCK, ccsha384_oid, ccsha384_initial, 0)
DIGEST(ccsha512, SHA512_Transform, SHA512_CTX, CCSHA512_OUTPUT_SIZE, sizeof(ccsha512_initial),
	SHA512_CBLOCK, ccsha512_oid, ccsha512_initial, 0)

void OPENSSL_cleanse(void *memory, size_t size)
{
	memset(memory, 0, size);
	// Says that something reads the memory, so the line above stays.
	__asm__ volatile("" : : "r"(memory) : "memory");
}

/* Where OpenSSL's context is made from the pieces, for as long as one call runs. */
union context {
	uint64_t aligned;
	unsigned char bytes[512];
};

void ccdigest_init(const struct ccdigest_info *info, ccdigest_ctx_t state)
{
	if (info->compress) {
		memset(state, 0, ccdigest_di_size(info));
		memcpy(state, info->initial_state, info->state_size);
		return;
	}
	union context context;

	info->init(info, context.bytes);
	info->unpack(info, state, context.bytes);
	OPENSSL_cleanse(context.bytes, info->context_size);
}

void ccdigest_update(const struct ccdigest_info *info, ccdigest_ctx_t state, size_t size,
	const void *data)
{
	if (size == 0)
		return;
	if (!info->compress) {
		union context context;

		info->pack(info, context.bytes, state);
		info->update(context.bytes, data, size);
		info->unpack(info, state, context.bytes);
		OPENSSL_cleanse(context.bytes, info->context_size);
		return;
	}
	unsigned char *held = ccdigest_data(info, state);
	size_t num = ccdigest_num(info, state);
	const unsigned char *bytes = data;

	ccdigest_nbits(info, state) += (uint64_t)size * 8;
	if (num) {
		size_t take = info->block_size - num;
		if (take > size)
			take = size;
		memcpy(held + num, bytes, take);
		num += take;
		bytes += take;
		size -= take;
		if (num == info->block_size) {
			info->compress((ccdigest_state_t)state, 1, held);
			num = 0;
		}
	}
	if (size >= info->block_size) {
		size_t blocks = size / info->block_size;
		info->compress((ccdigest_state_t)state, blocks, bytes);
		bytes += blocks * info->block_size;
		size -= blocks * info->block_size;
	}
	if (size)
		memcpy(held, bytes, size);
	ccdigest_num(info, state) = (uint32_t)(num + size);
}

void ccdigest_final(const struct ccdigest_info *info, ccdigest_ctx_t state, unsigned char *digest)
{
	if (!info->compress) {
		union context context;

		info->pack(info, context.bytes, state);
		info->final(info, digest, context.bytes);
		info->unpack(info, state, context.bytes);
		OPENSSL_cleanse(context.bytes, info->context_size);
		return;
	}
	unsigned char *held = ccdigest_data(info, state);
	size_t num = ccdigest_num(info, state);
	/* SHA-384 and SHA-512 keep the length in 16 bytes; the rest in 8. */
	size_t length = info->block_size == 128 ? 16 : 8;
	uint64_t bits = ccdigest_nbits(info, state);

	held[num++] = 0x80;
	if (num > info->block_size - length) {
		memset(held + num, 0, info->block_size - num);
		info->compress((ccdigest_state_t)state, 1, held);
		num = 0;
	}
	memset(held + num, 0, info->block_size - num);
	for (size_t at = 0; at < 8; at++) {
		size_t place = info->little_endian ? at : length - 1 - at;
		held[info->block_size - length + place] = (unsigned char)(bits >> (8 * at));
	}
	info->compress((ccdigest_state_t)state, 1, held);
	/* The state is words of 8 bytes where the block is 128, and of 4 elsewhere. */
	if (info->block_size == 128) {
		const uint64_t *words = (const uint64_t *)state;
		for (size_t at = 0; at < info->output_size / 8; at++)
			for (size_t byte = 0; byte < 8; byte++)
				digest[at * 8 + byte] =
					(unsigned char)(words[at] >> (8 * (7 - byte)));
	} else {
		const uint32_t *words = (const uint32_t *)state;
		for (size_t at = 0; at < info->output_size / 4; at++)
			for (size_t byte = 0; byte < 4; byte++) {
				size_t shift = info->little_endian ? byte : 3 - byte;
				digest[at * 4 + byte] = (unsigned char)(words[at] >> (8 * shift));
			}
	}
}

void ccdigest_clear(const struct ccdigest_info *info, ccdigest_ctx_t state)
{
	OPENSSL_cleanse(state, ccdigest_di_size(info));
}

void ccdigest(const struct ccdigest_info *info, size_t size, const void *data,
	unsigned char *digest)
{
	ccdigest_di_decl(info, state);

	ccdigest_init(info, state);
	ccdigest_update(info, state, size, data);
	ccdigest_final(info, state, digest);
	ccdigest_di_clear(info, state);
}

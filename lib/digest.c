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

DIGEST(ccsha1, SHA1, SHA_CTX, CCSHA1_OUTPUT_SIZE, SHA_CBLOCK)
DIGEST(ccsha224, SHA224, SHA256_CTX, CCSHA224_OUTPUT_SIZE, SHA256_CBLOCK)
DIGEST(ccsha256, SHA256, SHA256_CTX, CCSHA256_OUTPUT_SIZE, SHA256_CBLOCK)
DIGEST(ccsha384, SHA384, SHA512_CTX, CCSHA384_OUTPUT_SIZE, SHA512_CBLOCK)
DIGEST(ccsha512, SHA512, SHA512_CTX, CCSHA512_OUTPUT_SIZE, SHA512_CBLOCK)

static const struct digest *of(const struct ccdigest_info *info)
{
	return (const struct digest *)info;
}

void OPENSSL_cleanse(void *memory, size_t size)
{
	memset(memory, 0, size);
	// Says that something reads the memory, so the line above stays.
	__asm__ volatile("" : : "r"(memory) : "memory");
}

void ccdigest_init(const struct ccdigest_info *info, ccdigest_ctx_t state)
{
	of(info)->init(state);
}

void ccdigest_update(const struct ccdigest_info *info, ccdigest_ctx_t state, size_t size,
	const void *data)
{
	of(info)->update(state, data, size);
}

void ccdigest_final(const struct ccdigest_info *info, ccdigest_ctx_t state, unsigned char *digest)
{
	of(info)->final(digest, state);
}

void ccdigest_clear(const struct ccdigest_info *info, ccdigest_ctx_t state)
{
	OPENSSL_cleanse(state, info->state_size);
}

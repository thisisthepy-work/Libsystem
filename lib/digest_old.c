// SPDX-License-Identifier: Apache-2.0
// The older digests CommonCrypto asks Apple's cryptography library for, by OpenSSL, in the same way
// as digest.c. The ccdigest_init, ccdigest_update, ccdigest_final and ccdigest_clear that run them
// are in digest.c, which this file is linked with.
#include <corecrypto/ccmd2.h>
#include <corecrypto/ccmd4.h>
#include <corecrypto/ccmd5.h>
#include <corecrypto/ccripemd.h>
#include <openssl/md2.h>
#include <openssl/md4.h>
#include <openssl/md5.h>
#include <openssl/ripemd.h>
#include <string.h>

#include "digest.h"

/* As in digest.c: the hash each starts from, and the name it is known by. */
static const uint8_t ccmd2_initial[64] = { 0 };
static const uint8_t ccmd2_oid[] = { 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x02 };
static const uint32_t ccmd4_initial[4] = { 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476 };
static const uint8_t ccmd4_oid[] = { 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x04 };
static const uint32_t ccmd5_initial[4] = { 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476 };
static const uint8_t ccmd5_oid[] = { 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x05 };
static const uint32_t ccrmd160_initial[5] = {
	0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0 };
static const uint8_t ccrmd160_oid[] = { 0x2b, 0x24, 0x03, 0x02, 0x01 };

/*
 * MD2 is not held as the others are. CommonDigest.c copies its checksum from 48 bytes into the
 * hash state and its state from the start of it, 16 bytes each, so the hash state here is 64
 * bytes with those two in it and nothing between them that is read.
 */
static void ccmd2_pack(const struct ccdigest_info *info, void *made, const void *state)
{
	MD2_CTX *context = made;

	memset(context, 0, sizeof(*context));
	memcpy(context->state, ccdigest_state_u8(info, state), MD2_BLOCK);
	memcpy(context->cksm, ccdigest_state_u8(info, state) + 48, MD2_BLOCK);
	memcpy(context->data, ccdigest_data(info, state), MD2_BLOCK);
	context->num = ccdigest_num(info, state);
}

static void ccmd2_unpack(const struct ccdigest_info *info, void *state, const void *made)
{
	const MD2_CTX *context = made;

	memset(state, 0, ccdigest_di_size(info));
	memcpy(ccdigest_state_u8(info, state), context->state, MD2_BLOCK);
	memcpy(ccdigest_state_u8(info, state) + 48, context->cksm, MD2_BLOCK);
	memcpy(ccdigest_data(info, state), context->data, MD2_BLOCK);
	ccdigest_num(info, state) = context->num;
}

DIGEST_OBJECT_CUSTOM(ccmd2, MD2, MD2_CTX, CCMD2_OUTPUT_SIZE, sizeof(ccmd2_initial), MD2_BLOCK,
	ccmd2_oid, ccmd2_initial, NULL)
DIGEST_OBJECT(ccmd4, MD4_Transform, MD4_CTX, CCMD4_OUTPUT_SIZE, sizeof(ccmd4_initial),
	MD4_CBLOCK, ccmd4_oid, ccmd4_initial, 1)
DIGEST(ccmd5, MD5_Transform, MD5_CTX, CCMD5_OUTPUT_SIZE, sizeof(ccmd5_initial), MD5_CBLOCK,
	ccmd5_oid, ccmd5_initial, 1)
DIGEST_OBJECT(ccrmd160, RIPEMD160_Transform, RIPEMD160_CTX, CCRMD160_OUTPUT_SIZE,
	sizeof(ccrmd160_initial), RIPEMD160_CBLOCK, ccrmd160_oid, ccrmd160_initial, 1)

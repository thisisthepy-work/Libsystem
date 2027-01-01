// SPDX-License-Identifier: Apache-2.0
// What digest.c, digest_old.c and digest_sha3.c share: how a digest of OpenSSL's is held in the
// pieces a ccdigest_ctx is made of (ccdigest.h), and what callers do not see. OpenSSL's functions
// fail for a digest of an unknown size alone, so what they return says nothing here.
//
// A digest OpenSSL can take whole blocks into a hash state alone (SHA1_Transform and its kin) runs
// on the pieces themselves: digest.c fills and pads them, once for all of them. The hash state is
// at the start of OpenSSL's context for every one of these, so the transform is given a context of
// its own with the state copied in, because it may write where a public context keeps the data not
// yet taken in. MD2 and SHA-3 have no such transform, so their contexts are still made from the
// pieces, run, and taken back into them.
#pragma once
#include <corecrypto/ccdigest.h>
#include <string.h>

#define DIGEST_COMPRESS(name, transform, context, state_size, block) \
	static void name##_compress(ccdigest_state_t state, unsigned long blocks, const void *data) \
	{ \
		context made; \
		memcpy(&made, state, state_size); \
		for (unsigned long at = 0; at < blocks; at++) \
			transform(&made, (const unsigned char *)data + at * block); \
		memcpy(state, &made, state_size); \
	}

#define DIGEST_RUN(name, openssl) \
	static int name##_init(const struct ccdigest_info *info, void *context) \
	{ \
		(void)info; \
		return openssl##_Init(context); \
	} \
	static int name##_update(void *context, const void *data, size_t size) \
	{ \
		return openssl##_Update(context, data, size); \
	} \
	static int name##_final(const struct ccdigest_info *info, unsigned char *digest, \
		void *context) \
	{ \
		(void)info; \
		return openssl##_Final(digest, context); \
	}

#define DIGEST_INFO(name, context, output, state_size, block, oid, initial, compress) \
	{ output, state_size, block, sizeof(oid), oid, initial, compress, sizeof(context), \
		name##_pack, name##_unpack, name##_init, name##_update, name##_final, 0 }

#define DIGEST_INFO_DIRECT(name, output, state_size, block, oid, initial, little) \
	{ output, state_size, block, sizeof(oid), oid, initial, name##_compress, 0, \
		NULL, NULL, NULL, NULL, NULL, little }

#define DIGEST(name, transform, context, output, state_size, block, oid, initial, little) \
	DIGEST_COMPRESS(name, transform, context, state_size, block) \
	const struct ccdigest_info *name##_di(void) \
	{ \
		static const struct ccdigest_info it = \
			DIGEST_INFO_DIRECT(name, output, state_size, block, oid, initial, little); \
		return &it; \
	}

/* For a digest with no transform: its pack and unpack are written where it is. */
#define DIGEST_CUSTOM(name, openssl, context, output, state_size, block, oid, initial, \
		compress) \
	DIGEST_RUN(name, openssl) \
	const struct ccdigest_info *name##_di(void) \
	{ \
		static const struct ccdigest_info it = \
			DIGEST_INFO(name, context, output, state_size, block, oid, initial, compress); \
		return &it; \
	}
#define DIGEST_OBJECT_CUSTOM(name, openssl, context, output, state_size, block, oid, initial, \
		compress) \
	DIGEST_RUN(name, openssl) \
	const struct ccdigest_info name##_di = \
		DIGEST_INFO(name, context, output, state_size, block, oid, initial, compress);

/* For those CommonCrypto takes the address of instead of calling (ccmd4.h, ccripemd.h). */
#define DIGEST_OBJECT(name, transform, context, output, state_size, block, oid, initial, little) \
	DIGEST_COMPRESS(name, transform, context, state_size, block) \
	const struct ccdigest_info name##_di = \
		DIGEST_INFO_DIRECT(name, output, state_size, block, oid, initial, little);

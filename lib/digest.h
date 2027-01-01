// SPDX-License-Identifier: Apache-2.0
// What digest.c and digest_old.c share: what is behind a ccdigest_info of either file, and what
// callers do not see. OpenSSL's functions fail for a digest of an unknown size alone, so what they
// return says nothing here.
#pragma once
#include <corecrypto/ccdigest.h>

struct digest {
	struct ccdigest_info info;
	int (*init)(void *state);
	int (*update)(void *state, const void *data, size_t size);
	int (*final)(unsigned char *digest, void *state);
};

#define DIGEST(name, openssl, context, output, block) \
	_Static_assert(_Alignof(context) <= _Alignof(struct ccdigest_ctx), \
		"a caller's state is not aligned for " #openssl); \
	static int name##_init(void *state) { return openssl##_Init(state); } \
	static int name##_update(void *state, const void *data, size_t size) \
	{ \
		return openssl##_Update(state, data, size); \
	} \
	static int name##_final(unsigned char *digest, void *state) \
	{ \
		return openssl##_Final(digest, state); \
	} \
	const struct ccdigest_info *name##_di(void) \
	{ \
		static const struct digest it = { \
			{ output, sizeof(context), block }, name##_init, name##_update, name##_final }; \
		return &it.info; \
	}

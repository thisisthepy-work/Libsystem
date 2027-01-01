// SPDX-License-Identifier: Apache-2.0
// The older digests CommonCrypto asks Apple's cryptography library for, by OpenSSL, in the same way
// as digest.c: only the four functions CommonCrypto-600035's lib/CommonDigest.c calls. The
// ccdigest_init, ccdigest_update, ccdigest_final and ccdigest_clear that run them are in digest.c,
// which this file is linked with.
#include <corecrypto/ccmd2.h>
#include <corecrypto/ccmd4.h>
#include <corecrypto/ccmd5.h>
#include <corecrypto/ccripemd.h>
#include <openssl/md2.h>
#include <openssl/md4.h>
#include <openssl/md5.h>
#include <openssl/ripemd.h>

#include "digest.h"

DIGEST(ccmd2, MD2, MD2_CTX, CCMD2_OUTPUT_SIZE, MD2_BLOCK)
DIGEST(ccmd4, MD4, MD4_CTX, CCMD4_OUTPUT_SIZE, MD4_CBLOCK)
DIGEST(ccmd5, MD5, MD5_CTX, CCMD5_OUTPUT_SIZE, MD5_CBLOCK)
DIGEST(ccrmd160, RIPEMD160, RIPEMD160_CTX, CCRMD160_OUTPUT_SIZE, RIPEMD160_CBLOCK)

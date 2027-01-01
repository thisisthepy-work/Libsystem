/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
/*
 * The name was read off the calls in CommonCrypto-600035's lib/CommonDigest.c, and not off
 * corecrypto's own source or headers, which were not opened. The size macro follows ccsha1.h.
 */
#include <corecrypto/ccdigest.h>

#define CCMD2_OUTPUT_SIZE 16

#ifdef __cplusplus
extern "C" {
#endif
const struct ccdigest_info *ccmd2_di(void);
#ifdef __cplusplus
}
#endif

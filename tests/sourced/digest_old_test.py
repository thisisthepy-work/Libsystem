# SPDX-License-Identifier: Apache-2.0
"""Tests of the older digests (lib/digest_old.c over OpenSSL's files, with lib/digest.c for the
ccdigest functions that run them) on the computer that builds: as a program for each processor, of
which the other one's runs in QEMU."""

import hashlib
import os
import pathlib
import subprocess
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent.parent.parent
WORK = pathlib.Path(os.environ.get("LIBSYSTEM_WORK") or HERE / ".scratch/work").resolve()
PROCESSORS = {
    "x86_64": (["cc"], []),
    "arm64": (["aarch64-linux-gnu-gcc", "-static"], ["qemu-aarch64"]),
}
# (output size, block size) each digest says of itself.
SIZES = {"md2": (16, 16), "md4": (16, 64), "md5": (16, 64), "rmd160": (20, 64)}

# Reads lines of <digest> <bytes given at once> <data in hexadecimal, or -> and writes each digest.
PROGRAM = """
#include <corecrypto/ccmd2.h>
#include <corecrypto/ccmd4.h>
#include <corecrypto/ccmd5.h>
#include <corecrypto/ccripemd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void)
{
	static char line[4 << 20], name[16], hex[4 << 20];
	static unsigned char data[2 << 20];
	size_t at_once;

	while (fgets(line, sizeof(line), stdin) != NULL) {
		if (sscanf(line, "%15s %zu %s", name, &at_once, hex) != 3) return 2;
		const struct ccdigest_info *info =
			!strcmp(name, "md2") ? ccmd2_di() : !strcmp(name, "md4") ? ccmd4_di() :
			!strcmp(name, "md5") ? ccmd5_di() : ccrmd160_di();
		size_t size = 0;
		for (const char *digit = hex; digit[0] != '-' && digit[0] && digit[1]; digit += 2) {
			char two[3] = {digit[0], digit[1], 0};
			data[size++] = strtoul(two, NULL, 16);
		}
		// What is after the state and the digest must stay as it is.
		ccdigest_di_decl(info, state);
		unsigned char digest[80];
		memset(state, 0xEE, sizeof(state));
		memset(digest, 0xEE, sizeof(digest));
		ccdigest_init(info, state);
		for (size_t at = 0; at < size; at += at_once)
			ccdigest_update(info, state, size - at < at_once ? size - at : at_once, data + at);
		ccdigest_update(info, state, 0, NULL);
		ccdigest_final(info, state, digest);
		for (size_t at = 0; at < info->output_size; at++) printf("%02x", digest[at]);
		for (size_t at = info->output_size; at < sizeof(digest); at++)
			if (digest[at] != 0xEE) return 3;
		ccdigest_di_clear(info, state);
		for (size_t at = 0; at < info->state_size; at++)
			if (((unsigned char *)state)[at]) return 4;
		printf(" %zu %zu\\n", info->output_size, info->block_size);
	}
	return 0;
}
"""

# The examples RFC 1319, RFC 1320 and RFC 1321 publish for MD2, MD4 and MD5, and the published
# RIPEMD-160 examples, for the same inputs in the same order.
INPUTS = [b"", b"a", b"abc", b"message digest", b"abcdefghijklmnopqrstuvwxyz",
          b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", b"1234567890" * 8]
PUBLISHED = {
    "md2": ["8350e5a3e24c153df2275c9f80692773", "32ec01ec4a6dac72c0ab96fb34c0b5d1",
            "da853b0d3f88d99b30283a69e6ded6bb", "ab4f496bfb2a530b219ff33031fe06b0",
            "4e8ddff3650292ab5a4108c3aa47940b", "da33def2a42df13975352846c30338cd",
            "d5976f79d83d3a0dc9806c3c66f3efd8"],
    "md4": ["31d6cfe0d16ae931b73c59d7e0c089c0", "bde52cb31de33e46245e05fbdbd6fb24",
            "a448017aaf21d8525fc10ae87aa6729d", "d9130a8164549fe818874806e1c7014b",
            "d79e1c308aa5bbcdeea8ed63df412da9", "043f8582f241db351ce627e153e7f0e4",
            "e33b4ddc9c38f2199c3e7b164fcc0536"],
    "md5": ["d41d8cd98f00b204e9800998ecf8427e", "0cc175b9c0f1b6a831c399e269772661",
            "900150983cd24fb0d6963f7d28e17f72", "f96b697d7cb7938d525a2f31aaf161d0",
            "c3fcd3d76192e4007dfb496cca67e13b", "d174ab98d277d9f5a5611c2c9f419d9f",
            "57edf4a22be3c955ac49da2e2107b67a"],
    "rmd160": ["9c1185a5c5e9fc54612808977ee8f548b2258d31", "0bdc9d2d256b3ee9daae347be6f4dc835a467ffe",
               "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc", "5d0689ef49d2fae572b881b123a85ffa21595f36",
               "f71c27109c692c1b56bbdceb5b9d2865b3708dbc", "b0e20b6e3116640286ed3a87a5713079b21f5189",
               "9b752e45573d4b39f4dbd3323cab82bf63326bfb"],
}


class OldDigests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        source = pathlib.Path(folder.name) / "program.c"
        source.write_text(PROGRAM)
        openssl = WORK / "src/openssl"
        cls.programs = {}
        for name, (compiler, runner) in PROCESSORS.items():
            program = pathlib.Path(folder.name) / name
            subprocess.run(
                [*compiler, "-std=gnu17", "-O2", "-Wall", "-Werror", "-o", str(program), str(source),
                 *(f"-I{path}" for path in (HERE / "include", HERE / "lib/openssl", openssl / "include")),
                 str(HERE / "lib/digest.c"), str(HERE / "lib/digest_old.c"),
                 *(str(openssl / f"crypto/sha/{file}.c") for file in ("sha1dgst", "sha256", "sha512")),
                 str(openssl / "crypto/md2/md2_dgst.c"), str(openssl / "crypto/md4/md4_dgst.c"),
                 str(openssl / "crypto/md5/md5_dgst.c"), str(openssl / "crypto/ripemd/rmd_dgst.c")],
                check=True)
            cls.programs[name] = [*runner, str(program)]

    def digests(self, processor, cases):
        """(digest, output size, block size) of each (name, bytes at once, data)."""
        text = "".join(f"{name} {at_once} {data.hex() or '-'}\n" for name, at_once, data in cases)
        done = subprocess.run(self.programs[processor], input=text, text=True, stdout=subprocess.PIPE)
        self.assertEqual(done.returncode, 0)
        return [(digest, int(size), int(block)) for digest, size, block in
                (line.split() for line in done.stdout.splitlines())]

    def test_o_fr7_the_published_examples_come_out(self):
        cases = [(name, 1 << 20, data) for name in PUBLISHED for data in INPUTS]
        cases.append(("md5", 1 << 20, b"a" * 1_000_000))
        cases.append(("rmd160", 1 << 20, b"a" * 1_000_000))
        wanted = [(digest, *SIZES[name]) for name, digests in PUBLISHED.items() for digest in digests]
        wanted += [("7707d6ae4e027c70eea2a935c2296f21", *SIZES["md5"]),
                   ("52783243c1697bdbe16d37f97f68f08325dc1528", *SIZES["rmd160"])]
        for processor in PROCESSORS:
            with self.subTest(processor):
                self.assertEqual(self.digests(processor, cases), wanted)

    def test_o_fr7_every_length_and_every_cut_gives_the_same(self):
        # MD5 and RIPEMD-160 are also in hashlib; MD2 and MD4 are checked against themselves given
        # the data at once, which is what the published examples above pin down.
        data = bytes((7 * at + at // 256) % 256 for at in range(300))
        cases = [(name, 1000, data[:size]) for name in SIZES for size in range(300)]
        cases += [(name, at_once, data) for name in SIZES
                  for at_once in (1, 7, 15, 16, 17, 63, 64, 65, 127, 128, 129)]
        for processor in PROCESSORS:
            with self.subTest(processor):
                got = self.digests(processor, cases)
                # The last length case of each digest is the whole data at once.
                whole = {name: got[at * 300 + 299][0] for at, name in enumerate(SIZES)}
                for (name, _, given), (digest, size, block) in zip(cases, got):
                    self.assertEqual((size, block), SIZES[name])
                    if name in ("md5", "rmd160"):
                        other = hashlib.new("md5" if name == "md5" else "ripemd160", given)
                        self.assertEqual(digest, other.hexdigest())
                    elif len(given) == 300:
                        self.assertEqual(digest, whole[name])


if __name__ == "__main__":
    unittest.main()

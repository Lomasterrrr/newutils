/*
 * Copyright (c) 2025, lomaster. All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright notice,
 *   this list of conditions and the following disclaimer in the documentation
 *   and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 * AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE
 * LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

#include "../../include/base.h"

/* CRC-32C (Castagnoli). Public domain.
 * From libdnet (ip-util.c and crc32ct.h) */

#define U32(x) x##U /* constant suffix for 32 bits */

static uint32_t crc32tab[256] = { U32(0x00000000), U32(0xf26b8303),
	U32(0xe13b70f7), U32(0x1350f3f4), U32(0xc79a971f), U32(0x35f1141c),
	U32(0x26a1e7e8), U32(0xd4ca64eb), U32(0x8ad958cf), U32(0x78b2dbcc),
	U32(0x6be22838), U32(0x9989ab3b), U32(0x4d43cfd0), U32(0xbf284cd3),
	U32(0xac78bf27), U32(0x5e133c24), U32(0x105ec76f), U32(0xe235446c),
	U32(0xf165b798), U32(0x030e349b), U32(0xd7c45070), U32(0x25afd373),
	U32(0x36ff2087), U32(0xc494a384), U32(0x9a879fa0), U32(0x68ec1ca3),
	U32(0x7bbcef57), U32(0x89d76c54), U32(0x5d1d08bf), U32(0xaf768bbc),
	U32(0xbc267848), U32(0x4e4dfb4b), U32(0x20bd8ede), U32(0xd2d60ddd),
	U32(0xc186fe29), U32(0x33ed7d2a), U32(0xe72719c1), U32(0x154c9ac2),
	U32(0x061c6936), U32(0xf477ea35), U32(0xaa64d611), U32(0x580f5512),
	U32(0x4b5fa6e6), U32(0xb93425e5), U32(0x6dfe410e), U32(0x9f95c20d),
	U32(0x8cc531f9), U32(0x7eaeb2fa), U32(0x30e349b1), U32(0xc288cab2),
	U32(0xd1d83946), U32(0x23b3ba45), U32(0xf779deae), U32(0x05125dad),
	U32(0x1642ae59), U32(0xe4292d5a), U32(0xba3a117e), U32(0x4851927d),
	U32(0x5b016189), U32(0xa96ae28a), U32(0x7da08661), U32(0x8fcb0562),
	U32(0x9c9bf696), U32(0x6ef07595), U32(0x417b1dbc), U32(0xb3109ebf),
	U32(0xa0406d4b), U32(0x522bee48), U32(0x86e18aa3), U32(0x748a09a0),
	U32(0x67dafa54), U32(0x95b17957), U32(0xcba24573), U32(0x39c9c670),
	U32(0x2a993584), U32(0xd8f2b687), U32(0x0c38d26c), U32(0xfe53516f),
	U32(0xed03a29b), U32(0x1f682198), U32(0x5125dad3), U32(0xa34e59d0),
	U32(0xb01eaa24), U32(0x42752927), U32(0x96bf4dcc), U32(0x64d4cecf),
	U32(0x77843d3b), U32(0x85efbe38), U32(0xdbfc821c), U32(0x2997011f),
	U32(0x3ac7f2eb), U32(0xc8ac71e8), U32(0x1c661503), U32(0xee0d9600),
	U32(0xfd5d65f4), U32(0x0f36e6f7), U32(0x61c69362), U32(0x93ad1061),
	U32(0x80fde395), U32(0x72966096), U32(0xa65c047d), U32(0x5437877e),
	U32(0x4767748a), U32(0xb50cf789), U32(0xeb1fcbad), U32(0x197448ae),
	U32(0x0a24bb5a), U32(0xf84f3859), U32(0x2c855cb2), U32(0xdeeedfb1),
	U32(0xcdbe2c45), U32(0x3fd5af46), U32(0x7198540d), U32(0x83f3d70e),
	U32(0x90a324fa), U32(0x62c8a7f9), U32(0xb602c312), U32(0x44694011),
	U32(0x5739b3e5), U32(0xa55230e6), U32(0xfb410cc2), U32(0x092a8fc1),
	U32(0x1a7a7c35), U32(0xe811ff36), U32(0x3cdb9bdd), U32(0xceb018de),
	U32(0xdde0eb2a), U32(0x2f8b6829), U32(0x82f63b78), U32(0x709db87b),
	U32(0x63cd4b8f), U32(0x91a6c88c), U32(0x456cac67), U32(0xb7072f64),
	U32(0xa457dc90), U32(0x563c5f93), U32(0x082f63b7), U32(0xfa44e0b4),
	U32(0xe9141340), U32(0x1b7f9043), U32(0xcfb5f4a8), U32(0x3dde77ab),
	U32(0x2e8e845f), U32(0xdce5075c), U32(0x92a8fc17), U32(0x60c37f14),
	U32(0x73938ce0), U32(0x81f80fe3), U32(0x55326b08), U32(0xa759e80b),
	U32(0xb4091bff), U32(0x466298fc), U32(0x1871a4d8), U32(0xea1a27db),
	U32(0xf94ad42f), U32(0x0b21572c), U32(0xdfeb33c7), U32(0x2d80b0c4),
	U32(0x3ed04330), U32(0xccbbc033), U32(0xa24bb5a6), U32(0x502036a5),
	U32(0x4370c551), U32(0xb11b4652), U32(0x65d122b9), U32(0x97baa1ba),
	U32(0x84ea524e), U32(0x7681d14d), U32(0x2892ed69), U32(0xdaf96e6a),
	U32(0xc9a99d9e), U32(0x3bc21e9d), U32(0xef087a76), U32(0x1d63f975),
	U32(0x0e330a81), U32(0xfc588982), U32(0xb21572c9), U32(0x407ef1ca),
	U32(0x532e023e), U32(0xa145813d), U32(0x758fe5d6), U32(0x87e466d5),
	U32(0x94b49521), U32(0x66df1622), U32(0x38cc2a06), U32(0xcaa7a905),
	U32(0xd9f75af1), U32(0x2b9cd9f2), U32(0xff56bd19), U32(0x0d3d3e1a),
	U32(0x1e6dcdee), U32(0xec064eed), U32(0xc38d26c4), U32(0x31e6a5c7),
	U32(0x22b65633), U32(0xd0ddd530), U32(0x0417b1db), U32(0xf67c32d8),
	U32(0xe52cc12c), U32(0x1747422f), U32(0x49547e0b), U32(0xbb3ffd08),
	U32(0xa86f0efc), U32(0x5a048dff), U32(0x8ecee914), U32(0x7ca56a17),
	U32(0x6ff599e3), U32(0x9d9e1ae0), U32(0xd3d3e1ab), U32(0x21b862a8),
	U32(0x32e8915c), U32(0xc083125f), U32(0x144976b4), U32(0xe622f5b7),
	U32(0xf5720643), U32(0x07198540), U32(0x590ab964), U32(0xab613a67),
	U32(0xb831c993), U32(0x4a5a4a90), U32(0x9e902e7b), U32(0x6cfbad78),
	U32(0x7fab5e8c), U32(0x8dc0dd8f), U32(0xe330a81a), U32(0x115b2b19),
	U32(0x020bd8ed), U32(0xf0605bee), U32(0x24aa3f05), U32(0xd6c1bc06),
	U32(0xc5914ff2), U32(0x37faccf1), U32(0x69e9f0d5), U32(0x9b8273d6),
	U32(0x88d28022), U32(0x7ab90321), U32(0xae7367ca), U32(0x5c18e4c9),
	U32(0x4f48173d), U32(0xbd23943e), U32(0xf36e6f75), U32(0x0105ec76),
	U32(0x12551f82), U32(0xe03e9c81), U32(0x34f4f86a), U32(0xc69f7b69),
	U32(0xd5cf889d), U32(0x27a40b9e), U32(0x79b737ba), U32(0x8bdcb4b9),
	U32(0x988c474d), U32(0x6ae7c44e), U32(0xbe2da0a5), U32(0x4c4623a6),
	U32(0x5f16d052), U32(0xad7d5351) };

uint32_t
crc32c(uint8_t *buf, size_t buflen)
{
	/* Dont't use ~0L.  */
	uint32_t crc32 = U32(0xffffffff), t;
	uint8_t b0, b1, b2, b3;

	for (size_t i = 0; i < buflen; ++i)
#define CRC32C(c, d) ((c) = ((c) >> 8) ^ crc32tab[((c) ^ (d)) & 0xff])
		CRC32C(crc32, buf[i]);

	t = ~crc32;

	b0 = t & 0xff;
	b1 = (t >> 8) & 0xff;
	b2 = (t >> 16) & 0xff;
	b3 = (t >> 24) & 0xff;

	crc32 = (((uint32_t)b0 << 24) | ((uint32_t)b1 << 16) |
	    ((uint32_t)b2 << 8) | (uint32_t)b3);

	return crc32;
}

/* adler32.c -- compute the Adler-32 checksum of a data stream
 * Copyright (C) 1995-2011, 2016 Mark Adler */

#define BASE U32(65521)
#define NMAX 5552

#define DO1(ptr, i)                \
	{                          \
		adler += (ptr)[i]; \
		sum2 += adler;     \
	}
#define DO2(ptr, i)  \
	DO1(ptr, i); \
	DO1(ptr, i + 1);
#define DO4(ptr, i)  \
	DO2(ptr, i); \
	DO2(ptr, i + 2);
#define DO8(ptr, i)  \
	DO4(ptr, i); \
	DO4(ptr, i + 4);
#define DO16(ptr)    \
	DO8(ptr, 0); \
	DO8(ptr, 8);

#define MOD(a)	 a %= BASE
#define MOD28(a) a %= BASE
#define MOD63(a) a %= BASE

uint32_t
adler32(uint32_t adler, uint8_t *buf, size_t buflen)
{
	uint32_t sum2;
	uint32_t i;

	if (!buf)
		/* misra c moment */
		return U32(1);

	sum2 = (adler >> 16) & 0xffff;
	adler &= 0xffff;

	if (buflen == 1) {
		adler += *buf;
		if (adler >= BASE)
			adler -= BASE;
		sum2 += adler;
		if (sum2 >= BASE)
			sum2 -= BASE;
		goto out;
	}

	if (buflen < 16) {
		while (buflen--) {
			adler += *buf++;
			sum2 += adler;
		}
		if (adler >= BASE)
			adler -= BASE;
		MOD28(sum2);
		goto out;
	}

	while (buflen >= NMAX) {
		buflen -= NMAX;
		i = NMAX / 16;

		do {
			DO16(buf);
			buf += 16;
		} while (--i);

		MOD(adler);
		MOD(sum2);
	}

	if (buflen) {
		while (buflen >= 16) {
			buflen -= 16;
			DO16(buf);
			buf += 16;
		}

		while (buflen--) {
			adler += *buf++;
			sum2 += adler;
		}

		MOD(adler);
		MOD(sum2);
	}

out:
	return (adler | (sum2 << 16));
}

/* Changed libdnet + nmap.  */

inline static int
in_cksum_add(void *ptr, size_t n, int cksum)
{
	uint16_t *p = (uint16_t *)ptr;
	size_t i = n / 2;

	while (i--)
		cksum += *p++;

	return (n & 1) ? (cksum += htons((uint16_t)(*(uint8_t *)p << 8))) :
			 cksum;
}

uint16_t
in_cksum(uint16_t *ptr, size_t n)
{
	int sum = in_cksum_add(ptr, n, 0);

#define in_cksum_carry(x) \
	((x) = ((x) >> 16) + ((x) & 0xffff), (~((x) + ((x) >> 16)) & 0xffff))

	return (in_cksum_carry(sum));
}

uint16_t
in_pseudocksum(uint8_t *src, uint8_t *dst, uint8_t proto, uint16_t len,
    void *ptr)
{
	uint8_t hdr[12];
	int sum;

	memcpy(hdr, src, 4);
	memcpy(hdr + 4, dst, 4);
	hdr[8] = 0;
	hdr[9] = proto;
	*(uint16_t *)(hdr + 10) = htons(len);

	sum = in_cksum_add(hdr, sizeof(hdr), 0);
	sum = in_cksum_add(ptr, len, sum);
	sum = in_cksum_carry(sum);

	if (proto == 17 && sum == 0)
		sum = 0xffff;

	return (uint16_t)sum;
}

uint16_t
in6_pseudocksum(uint8_t *src, uint8_t *dst, uint8_t proto, uint32_t len,
    void *ptr)
{
	uint8_t hdr[40];
	int sum;

	memcpy(hdr, src, 16);
	memcpy(hdr + 16, dst, 16);
	memset(hdr + 36, 0, 3);
	hdr[39] = proto;
	*(uint32_t *)(hdr + 32) = htonl(len);

	sum = in_cksum_add(hdr, sizeof(hdr), 0);
	sum = in_cksum_add(ptr, len, sum);
	sum = in_cksum_carry(sum);

	if (proto == 17 && sum == 0)
		sum = 0xffff;

	return (uint16_t)sum;
}

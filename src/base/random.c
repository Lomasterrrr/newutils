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

/* Core "random_" interface.  */
static uint64_t (*RAND)(void) = NULL;
static void (*SRAND)(uint64_t) = NULL;

/* Seeds for methods.  */
static uint64_t romuduojr_s1, romuduojr_s2;
static uint64_t splitmix64_s;

void
random_init(uint64_t (*rand)(void), void (*srand)(uint64_t))
{
	RAND = rand;
	SRAND = srand;
}

void
random_srand(uint64_t seed)
{
	if (SRAND)
		SRAND(seed);
}

uint64_t
random_rand(void)
{
	return (RAND) ? RAND() : 0;
}

uint64_t
random_range(uint64_t min, uint64_t max)
{
	if (min > max)
		return 0;
	if (min == max)
		return min;
	return min + (random_rand() % (max - min + 1UL));
}

uint32_t
random_u32(void)
{
	return (uint32_t)random_range(0, UINT_MAX);
}

uint16_t
random_u16(void)
{
	return (uint16_t)random_range(0, USHRT_MAX);
}

uint8_t
random_u8(void)
{
	return (uint8_t)random_range(0, UCHAR_MAX);
}

uint32_t
random_ipv4(void)
{
	/* Ready to use IPv4 address.  */
	return (uint32_t)(htonl(((uint32_t)(random_u8()) << 24) |
	    ((uint32_t)(random_u8()) << 16) | ((uint32_t)(random_u8()) << 8) |
	    (uint32_t)random_u8()));
}

uint64_t
splitmix64(void)
{
	uint64_t z = (splitmix64_s += 0x9e3779b97f4a7c15ULL);
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
	z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
	z = z ^ (z >> 31);
	return z;
}

void
splitmix64_seed(uint64_t seed)
{
	splitmix64_s = seed;
}

#define ROTL64(d, lrot) (((d) << (lrot)) | ((d) >> (64 - (lrot))))

uint64_t
romuduojr(void)
{
	uint64_t xp = romuduojr_s1;
	romuduojr_s1 = 15241094284759029579u * romuduojr_s2;
	romuduojr_s2 = romuduojr_s2 - xp;
	romuduojr_s2 = ROTL64(romuduojr_s2, 27);
	return xp;
}

void
romuduojr_seed(uint64_t seed)
{
	romuduojr_s1 = seed ^ 0xA5A5A5A5A5A5A5A5UL;
	romuduojr_s2 = seed * 0x5851F42D4C957F2DUL + 1;
}

uint64_t
arc4_random(void)
{
	uint64_t n;
	arc4random_buf(&n, sizeof(n));
	return n;
}

char *
randomstr(size_t len, const char *dict)
{
	size_t dictlen, i;
	char *str = (char *)malloc(len + 1);
	if (!str)
		return NULL;

	dictlen = strlen(dict);
	for (i = 0; i < len; i++)
		str[i] = dict[random_u32() % dictlen];

	str[len] = 0;
	return str;
}

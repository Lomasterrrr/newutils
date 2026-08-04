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

bool
u_numarg(const char *nptr, uint64_t min, uint64_t max, void *buf, size_t n)
{
	char *endptr;
	uint64_t val;

	if (!nptr || !buf || !n)
		return 0;
	while (isspace((uint8_t)*nptr))
		nptr++;
	if (*nptr == '-')
		return 0;

	errno = 0;
	val = strtoull(nptr, &endptr, 10);
	if (errno != 0)
		return 0;
	if (endptr == nptr)
		return 0;
	while (isspace((uint8_t)*endptr))
		endptr++;
	if (*endptr)
		return 0;
	if (val < min || val > max)
		return 0;

	switch (n) {
	case sizeof(uint64_t):
		*(uint64_t *)buf = (uint64_t)val;
		break;
	case sizeof(uint32_t):
		*(uint32_t *)buf = (uint32_t)val;
		break;
	case sizeof(uint16_t):
		*(uint16_t *)buf = (uint16_t)val;
		break;
	case sizeof(uint8_t):
		*(uint8_t *)buf = (uint8_t)val;
		break;
	default:
		return 0;
	}

	return 1;
}

bool
numarg(const char *nptr, long long min, long long max, void *buf, size_t n)
{
	long long val;
	char *endptr;

	if (!nptr || !buf || !n)
		return 0;
	while (isspace((uint8_t)*nptr))
		nptr++;

	errno = 0;
	val = strtoll(nptr, &endptr, 10);
	if (errno != 0)
		return 0;
	if (endptr == nptr)
		return 0;
	while (isspace((uint8_t)*endptr))
		endptr++;
	if (*endptr)
		return 0;
	if (val < min || val > max)
		return 0;

	switch (n) {
	case sizeof(long long):
		*(long long *)buf = (long long)val;
		break;
	case sizeof(int):
		*(int *)buf = (int)val;
		break;
	case sizeof(short):
		*(short *)buf = (short)val;
		break;
	case sizeof(char):
		*(char *)buf = (char)val;
		break;
	default:
		return 0;
	}

	return 1;
}

const char *
timefmt(long long ns, char *buf, size_t n)
{
	const char *prefixes[] = { "ns", "μs", "ms", "sec", "min", "h", "d" };
	double val = (double)ns;
	int prfx = 0;

	if (val >= 86400000000000.0) {
		prfx = 6;
		val /= 86400000000000.0;
	} else if (val >= 3600000000000.0) {
		prfx = 5;
		val /= 3600000000000.0;
	} else if (val >= 60000000000.0) {
		prfx = 4;
		val /= 60000000000.0;
	} else if (val >= 1000000000.0) {
		prfx = 3;
		val /= 1000000000.0;
	} else if (val >= 1000000.0) {
		prfx = 2;
		val /= 1000000.0;
	} else if (val >= 1000.0) {
		prfx = 1;
		val /= 1000.0;
	}

	snprintf(buf, n, "%.2f %s", val, prefixes[prfx]);
	return buf;
}

void
sleepns(long long ns)
{
	struct timespec rem,
	    req = { .tv_sec = (ns / 1000000000), .tv_nsec = (ns % 1000000000) };
	nanosleep(&req, &rem);
}

long long
strtons(const char *ptr)
{
	char unit[3] = { 0 };
	long long val;
	char *endptr;
	size_t n;

	if (!ptr)
		return -1;

	errno = 0;
	val = strtoll(ptr, &endptr, 10);
	if (!*endptr)
		return val;
	if (endptr == ptr)
		return -1;

	n = strlen(endptr);
	if (n > 2)
		return -1;

	strncpy(unit, endptr, 2);
	if (!strcmp(unit, "ms"))
		val *= 1000000LL;
	else if (!strcmp(unit, "s"))
		val *= 1000000000LL;
	else if (!strcmp(unit, "m"))
		val *= 60000000000LL;
	else if (!strcmp(unit, "h"))
		val *= 3600000000000LL;
	else
		val = -1;

	return val;
}

void
ip_btom(int af, int bits, uint8_t *buf)
{
	uint32_t tmp;
	int n, h;

	switch (af) {
	case AF_INET:
		tmp = (bits) ? htonl(0xffffffff << (32 - bits)) : 0;
		memcpy(buf, &tmp, 4);
		break;
	case AF_INET6:
		n = bits / 8;
		h = bits % 8;

		if (n > 0)
			memset(buf, 0xff, (uint64_t)n);
		if (n < 16) {
			buf[n] = (uint8_t)(h) ? (uint8_t)(0xff << (8 - h)) :
						0x00;
			if (n + 1 < 16)
				memset(buf + n + 1, 0x00,
				    (uint64_t)(16 - n - 1));
		}
		break;
	}
}

void
ip_net(uint8_t *p, uint8_t *mask, uint8_t *buf)
{
	int i, j;
	for (i = 0; i <= 15; i++)
		for (j = 7; j >= 0; j--)
			if ((mask[i] & (1 << j)))
				buf[i] |= (p[i] & (1 << j));
}

bool
resolveipv4(const char *hostname, struct in_addr *buf)
{
	struct addrinfo hints = { .ai_family = AF_INET,
		.ai_socktype = SOCK_STREAM },
			*res, *p;
	size_t n = 0;

	if (getaddrinfo(hostname, NULL, &hints, &res) == 0) {
		for (p = res; p; p = p->ai_next)
			if (p->ai_family == AF_INET)
				n++;

		memcpy(buf, &((struct sockaddr_in *)res->ai_addr)->sin_addr, 4);
		if (n > 1)
			warnx("%s has %zu ipv4 addresses; using %s", hostname,
			    n, inet_ntoa(*buf));

		freeaddrinfo(res);
		return 1;
	}
	return 0;
}

bool
resolveipv6(const char *hostname, struct in6_addr *buf)
{
	struct addrinfo hints = { .ai_family = AF_INET6,
		.ai_socktype = SOCK_STREAM },
			*res, *p;
	char addrstr[INET6_ADDRSTRLEN];
	size_t n = 0;

	if (getaddrinfo(hostname, NULL, &hints, &res) == 0) {
		for (p = res; p; p = p->ai_next)
			if (p->ai_family == AF_INET6)
				n++;

		memcpy(buf, &((struct sockaddr_in6 *)res->ai_addr)->sin6_addr,
		    sizeof(struct in6_addr));

		if (n > 1) {
			inet_ntop(AF_INET6, buf, addrstr, sizeof(addrstr));
			warnx("%s has %zu ipv6 addresses; using %s", hostname,
			    n, addrstr);
		}

		freeaddrinfo(res);
		return 1;
	}
	return 0;
}

void
tvsub(struct timeval *out, struct timeval *in)
{
	if ((out->tv_usec -= in->tv_usec) < 0) {
		out->tv_sec--;
		out->tv_usec += 1000000;
	}
	out->tv_sec -= in->tv_sec;
}

const char *
ipaddr_ntoa(ipaddr_t *pin)
{
	if (pin) {
		static char tmp[INET6_ADDRSTRLEN];
		memset(tmp, 0, sizeof(tmp));
		return inet_ntop(pin->af,
		    ((pin->af == AF_INET) ? (void *)&pin->ip.v4 :
					    (void *)&pin->ip.v6),
		    tmp, sizeof(tmp));
	}
	return NULL;
}

bool
ipaddr_pton(const char *cp, ipaddr_t *dst)
{
	if (cp && dst) {
		if (inet_pton(AF_INET, cp, &dst->ip.v4) == 1) {
			dst->af = AF_INET;
			return 1;
		} else if (inet_pton(AF_INET6, cp, &dst->ip.v6) == 1) {
			dst->af = AF_INET6;
			return 1;
		}
	}
	return 0;
}

void
p128(__uint128_t v)
{
	if (v > 9)
		p128(v / 10);
	putchar((uint8_t)(v % 10 + '0'));
}

/* thanks nmap */
uint8_t *
hex_ahtoh(char *txt, size_t *hexlen)
{
	char auxbuff[1024] = { 0 };
	static uint8_t dst[16384];
	size_t dstlen = 16384;
	char *start = NULL;
	char twobytes[3];
	uint32_t i = 0, j = 0;

	if (!txt || !hexlen)
		return NULL;
	if (strlen(txt) == 0)
		return NULL;

	memset(dst, 0, sizeof(dst));
	if (!strncmp("0x", txt, 2)) {
		if (strlen(txt) == 2)
			return NULL;
		start = txt + 2;
	} else if (!strncmp("\\x", txt, 2)) {
		if (strlen(txt) == 2)
			return NULL;
		for (i = 0; i < strlen(txt) && j < 1023; i++)
			if (txt[i] != '\\' && txt[i] != 'x' && txt[i] != 'X')
				auxbuff[j++] = txt[i];
		auxbuff[j] = '\0';
		start = auxbuff;
	} else
		start = txt;
	for (i = 0; i < strlen(start); i++)
		if (!isxdigit(start[i]))
			return NULL;
	if (strlen(start) % 2 != 0)
		return NULL;
	for (i = 0, j = 0; j < dstlen && i < strlen(start) - 1; i += 2) {
		twobytes[0] = start[i];
		twobytes[1] = start[i + 1];
		twobytes[2] = '\0';
		dst[j++] = (uint8_t)strtol(twobytes, NULL, 16);
	}

	*hexlen = j;
	return dst;
}

ssize_t
ipv6_offset(uint8_t *buf, size_t n)
{
	if (!buf || n < 40)
		return -1;

	ssize_t off = 40, tmp;
	uint8_t nxt = buf[6];

	for (;;) {
		switch (nxt) {
		case 0:
		case 50:
		case 135:
		case 43:
		case 51:
		case 44:
		case 60:
		case 139:
		case 140:
			break;
		default:
			return off;
		}

		if (off + 2 > n)
			return -1;

		switch (nxt) {
		case 44: /* FRAGMENT */
			if (off + 8 > n)
				return -1;
			nxt = buf[off];
			off += 8;
			continue;
		case 51: { /* AH */
			tmp = (buf[off + 1] + 2) * 4;
			if (tmp < 8)
				return -1;
			if (off + tmp > n)
				return -1;

			nxt = buf[off];
			off += tmp;
			continue;
		}
		case 50: /* ESP (needs to be decrypted) */
			return off;
		}

		tmp = (buf[off + 1] + 1) * 8;
		if (tmp < 8)
			return -1;
		if (off + tmp > n)
			return -1;

		nxt = buf[off];
		off += tmp;
	}

	/* NOTREACHED */
	return -1;
}

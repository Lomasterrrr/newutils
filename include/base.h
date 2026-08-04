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

#ifndef NU_BASE_H
#define NU_BASE_H

#include "include.h"

/* For universal.  */
typedef struct {
	int af;
	union {
		struct in_addr v4;
		struct in6_addr v6;
	} ip;
} ipaddr_t;
const char *ipaddr_ntoa(ipaddr_t *pin);
bool ipaddr_pton(const char *cp, ipaddr_t *dst);

/* Noreturn processing.  */
#if defined(__cplusplus)
#define NORETURN [[noreturn]]
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
#define NORETURN _Noreturn
#elif defined(__GNUC__)
#define NORETURN __attribute__((noreturn))
#else
#define NORETURN /* vacuum */
#endif

/* For struct ether_addr.  */
#if defined(__linux__) || defined(__OpenBSD__)
#define nu_ether_octet ether_addr_octet
#else
#define nu_ether_octet octet
#endif

/* Ecce, data link interface (libdnet style).  */
typedef struct dlt_handle dlt_t; /* See, if.c */
#define DLT_BUFLEN 65535

/* Callback for recv_cb: <frame> <frame len> <arg>.  */
typedef bool (*dlt_rcall_t)(void *, size_t, void *);

/* Open file descriptor; return object *dlt.  */
dlt_t *dlt_open(const char *if_name);

/* Send frame <ptr> of size <n> based on <dlt>.  */
ssize_t dlt_send(dlt_t *dlt, void *ptr, size_t n);

/* Recv frame <ptr> of size <n> based on <dlt>.  */
ssize_t dlt_recv(dlt_t *dlt, void *ptr, size_t n);

/* Recv frame with callback <cb> (with <arg>) and
   timeout <ns> to <buf> with len <n>; <ts_s, ts_e>
   is timestamps.  */
ssize_t dlt_recv_cb(dlt_t *dlt, void *buf, size_t n, dlt_rcall_t cb, void *arg,
    long long ns, struct timeval *ts_s, struct timeval *ts_e);

/* Close file descriptor; based on <dlt> */
void dlt_close(dlt_t *dlt);

/* For interface (device) data.  */
typedef struct {
	char name[IF_NAMESIZE];
	int index;
	int flags;
	int mtu;

	uint8_t src[6];
	uint8_t dst[6];
	uint8_t srcip4[4];
	uint8_t srcip6[16];
	uint8_t gate4[4];

	bool support4;
	bool support6;
} if_data_t;

/* Fill <buf> interface data; if <if_name> = NULL:
  get first good interface */
bool if_get(const char *if_name, if_data_t *buf);
bool __is_network_sendable(if_data_t *buf);

/* Write this structure */
void if_output(FILE *stream, if_data_t *ifd);

/* IPv4 checksum.  */
uint16_t in_cksum(uint16_t *ptr, size_t n);

/* IPv4/IPv6 checksum on pseudo header.  */
uint16_t in_pseudocksum(uint8_t *src, uint8_t *dst, uint8_t proto, uint16_t len,
    void *ptr);

uint16_t in6_pseudocksum(uint8_t *src, uint8_t *dst, uint8_t proto,
    uint32_t len, void *ptr);

/* For SCTP.  */
uint32_t adler32(uint32_t adler, uint8_t *buf, size_t buflen);
uint32_t crc32c(uint8_t *buf, size_t buflen);

/* Init method, for "random_" interface.  */
void random_init(uint64_t (*rand)(void), void (*srand)(uint64_t));
void random_srand(uint64_t seed); /* As srand() func.  */
uint64_t random_rand(void);	  /* As rand() func.   */

/* Random range <min> and <max>.  */
uint64_t random_range(uint64_t min, uint64_t max);

uint32_t random_u32(void);  /* Random 32 bit.  */
uint16_t random_u16(void);  /* Random 16 bit.  */
uint8_t random_u8(void);    /* Random 8 bit.  */
uint32_t random_ipv4(void); /* Random IPv4 address.  */

/* Random string.  */
#define DEFAULT_DICTIONARY \
	"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
char *randomstr(size_t len, const char *dict);

/* Accuracy methods.  */
uint64_t arc4_random(void); /* Use arc4random.  */

/* Most speed methods.  */
uint64_t splitmix64(void);
void splitmix64_seed(uint64_t seed);
uint64_t romuduojr(void); /* Very simple method. */
void romuduojr_seed(uint64_t seed);

/* Convert ASCII string in uint64_t with range <min>
   and <max>; writting output in <dst>.  */
bool u_numarg(const char *nptr, uint64_t min, uint64_t max, void *buf,
    size_t n);

/* Convert ASCII string in long long with range <min>
   and <max>; writting output in <dst>.  */
bool numarg(const char *nptr, long long min, long long max, void *buf,
    size_t n);

/* Output beautiful format.  */
const char *timefmt(long long ns, char *buf, size_t n);

/* Sleep delay in nanoseconds.  */
void sleepns(long long ns);

/* String time to nanoseconds; ex.: 10ms, 5s.  */
long long strtons(const char *ptr);

/* Get mask.  */
void ip_btom(int af, int bits, uint8_t *buf);

/* Get network addr.  */
void ip_net(uint8_t *p, uint8_t *mask, uint8_t *buf);

/* Get ipv4 from dns.  */
bool resolveipv4(const char *hostname, struct in_addr *buf);

/* Get ipv6 from dns.  */
bool resolveipv6(const char *hostname, struct in6_addr *buf);

/* Timeval sub; out = out - in.  */
void tvsub(struct timeval *out, struct timeval *in);

/* Print __uint128_t.  */
void p128(__uint128_t v);

/* Ascii hex to real hex.  */
uint8_t *hex_ahtoh(char *txt, size_t *hexlen);

/* Get offset to real payload; the buffer and length should
 * be specified without taking into account the datalink
 * header.  */
ssize_t ipv6_offset(uint8_t *buf, size_t n);

#endif

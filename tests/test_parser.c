/*
 * Copyright 2026 Digitalwave Hungary Ltd.
 * Author: Ervin Hegedus <airween@digitalwave.hu>
 * SPDX-License-Identifier: Apache-2.0
 *
 * Parser unit tests. Linked with --wrap for malloc and the digest functions,
 * so that failures can be injected.
 */
#include "../ja4_parser.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/evp.h>

static int failures, checks;
static int fail_malloc_at = -1;     /* counts down; 0 fails */
static int fail_digest;

void *__real_malloc(size_t n);
void *__wrap_malloc(size_t n);
int __real_EVP_DigestFinal_ex(EVP_MD_CTX *c, unsigned char *md, unsigned *n);
int __wrap_EVP_DigestFinal_ex(EVP_MD_CTX *c, unsigned char *md, unsigned *n);

void *__wrap_malloc(size_t n)
{
    if (fail_malloc_at >= 0 && fail_malloc_at-- == 0) {
        return NULL;
    }
    return __real_malloc(n);
}

int __wrap_EVP_DigestFinal_ex(EVP_MD_CTX *c, unsigned char *md, unsigned *n)
{
    return fail_digest ? 0 : __real_EVP_DigestFinal_ex(c, md, n);
}

#define CHECK(cond) check((cond), #cond, __LINE__)

static void check(int ok, const char *what, int line)
{
    checks++;
    if (!ok) {
        failures++;
        printf("FAIL line %d: %s\n", line, what);
    }
}

/* ---- building hellos ---- */

typedef struct {
    unsigned char b[300000];
    size_t n;
} buf_t;

typedef struct {
    unsigned version;
    buf_t ciphers, exts;
    int no_ext_block;
} hello_t;

static hello_t H;
static buf_t M;

static void u8(buf_t *b, unsigned v) { b->b[b->n++] = (unsigned char)v; }
static void u16(buf_t *b, unsigned v) { u8(b, v >> 8); u8(b, v & 0xff); }
static void raw(buf_t *b, const void *p, size_t n)
{
    if (n) {
        memcpy(b->b + b->n, p, n);
    }
    b->n += n;
}

/* "1301,c02b" -> u16 values */
static void hexlist(buf_t *b, const char *s)
{
    while (*s) {
        u16(b, (unsigned)strtoul(s, NULL, 16));
        s += 4;
        if (*s == ',') {
            s++;
        }
    }
}

static void start(const char *ciphers)
{
    H.version = 0x0303;
    H.ciphers.n = H.exts.n = 0;
    H.no_ext_block = 0;
    hexlist(&H.ciphers, ciphers);
}

static void ext(unsigned type, const void *data, size_t n)
{
    u16(&H.exts, type);
    u16(&H.exts, (unsigned)n);
    raw(&H.exts, data, n);
}

static void ext_versions(const char *list)
{
    static buf_t l, e;

    l.n = e.n = 0;
    hexlist(&l, list);
    u8(&e, (unsigned)l.n);
    raw(&e, l.b, l.n);
    ext(0x002b, e.b, e.n);
}

static void ext_sigs(const char *list)
{
    static buf_t l, e;

    l.n = e.n = 0;
    hexlist(&l, list);
    u16(&e, (unsigned)l.n);
    raw(&e, l.b, l.n);
    ext(0x000d, e.b, e.n);
}

/* up to two names; n < 0 means absent */
static void ext_alpn(const char *a, int an, const char *b, int bn)
{
    static buf_t l, e;

    l.n = e.n = 0;
    if (an >= 0) {
        u8(&l, (unsigned)an);
        raw(&l, a, (size_t)an);
    }
    if (bn >= 0) {
        u8(&l, (unsigned)bn);
        raw(&l, b, (size_t)bn);
    }
    u16(&e, (unsigned)l.n);
    raw(&e, l.b, l.n);
    ext(0x0010, e.b, e.n);
}

static void finish(void)
{
    size_t body;
    int i;

    M.n = 0;
    u8(&M, 1);
    u8(&M, 0); u16(&M, 0);
    u16(&M, H.version);
    for (i = 0; i < 32; i++) {
        u8(&M, (unsigned)i);
    }
    u8(&M, 32);
    for (i = 0; i < 32; i++) {
        u8(&M, 0xee);
    }
    u16(&M, (unsigned)H.ciphers.n);
    raw(&M, H.ciphers.b, H.ciphers.n);
    u8(&M, 1); u8(&M, 0);
    if (!H.no_ext_block) {
        u16(&M, (unsigned)H.exts.n);
        raw(&M, H.exts.b, H.exts.n);
    }
    body = M.n - 4;
    M.b[1] = (unsigned char)(body >> 16);
    M.b[2] = (unsigned char)(body >> 8);
    M.b[3] = (unsigned char)body;
}

/* Parse from an exact-size heap copy, so ASan sees any overread. */
static ja4_rc_t parse(const unsigned char *p, size_t n, size_t max_raw,
                      ja4_result_t *res)
{
    unsigned char *copy = __real_malloc(n ? n : 1);
    ja4_rc_t rc;

    memcpy(copy, p, n);
    rc = ja4_parse(copy, n, max_raw != 0, max_raw, res);
    free(copy);
    return rc;
}

#define EXPECT(ja4_, raw_) expect(ja4_, raw_, __LINE__)

/* NULL: do not compare. A short ja4 compares as a prefix. */
static void expect(const char *ja4, const char *rawfp, int line)
{
    ja4_result_t res;
    ja4_rc_t rc;

    finish();
    rc = parse(M.b, M.n, 65536, &res);
    check(rc == JA4_RC_OK, "parse ok", line);
    if (rc != JA4_RC_OK) {
        return;
    }
    check(strlen(res.ja4) == JA4_LEN, "length", line);
    if (ja4 && strncmp(res.ja4, ja4, strlen(ja4))) {
        printf("  got %s, want %s\n", res.ja4, ja4);
        check(0, "ja4", line);
    }
    if (rawfp && (!res.raw || strcmp(res.raw, rawfp)
                  || res.raw_len != strlen(rawfp))) {
        printf("  got %s,\n want %s\n", res.raw ? res.raw : "(null)", rawfp);
        check(0, "raw", line);
    }
    checks += 2;
    ja4_result_clear(&res);
}

static void expect_rc(ja4_rc_t want, int line)
{
    ja4_result_t res;
    ja4_rc_t rc;

    finish();
    rc = parse(M.b, M.n, 65536, &res);
    if (rc != want) {
        printf("  got \"%s\", want \"%s\"\n", ja4_rc_str(rc), ja4_rc_str(want));
    }
    check(rc == want, "return code", line);
    ja4_result_clear(&res);
}
#define EXPECT_RC(rc) expect_rc(rc, __LINE__)

#define EX_CIPHERS "1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014," \
                   "009c,009d,002f,0035"
#define EX_SIGS "0403,0804,0401,0503,0805,0501,0806,0601"
#define EX_RAW_AB "t13d1516h2_002f,0035,009c,009d,1301,1302,1303,c013,c014," \
                  "c02b,c02c,c02f,c030,cca8,cca9_0005,000a,000b,000d,0012," \
                  "0015,0017,001b,0023,002b,002d,0033,4469,ff01"

/* The example of the specification; GREASE added everywhere if asked. */
static void example(const char *sigs, int grease)
{
    static const unsigned order[] = {
        0x001b, 0, 0x0033, 0x0010, 0x4469, 0x0017, 0x002d, 0x000d, 0x0005,
        0x0023, 0x0012, 0x002b, 0xff01, 0x000b, 0x000a, 0x0015
    };
    size_t i;

    start(grease ? "0a0a," EX_CIPHERS ",fafa" : EX_CIPHERS);
    if (grease) {
        ext(0x1a1a, "", 0);
    }
    for (i = 0; i < sizeof(order) / sizeof(order[0]); i++) {
        switch (order[i]) {
        case 0x0010: ext_alpn("h2", 2, "http/1.1", 8); break;
        case 0x002b: ext_versions(grease ? "dada,0304,0303" : "0304,0303"); break;
        case 0x000d: ext_sigs(sigs); break;
        default:     ext(order[i], "abc", 3);
        }
    }
    if (grease) {
        ext(0xeaea, "\0", 1);
    }
}

static void test_example(void)
{
    example(EX_SIGS, 0);
    EXPECT("t13d1516h2_8daaf6152771_e5627efa2ab1", EX_RAW_AB "_" EX_SIGS);
    /* GREASE in ciphers, extensions, versions, signature algorithms */
    example("baba," EX_SIGS ",3a3a", 1);
    EXPECT("t13d1516h2_8daaf6152771_e5627efa2ab1", EX_RAW_AB "_" EX_SIGS);
    /* no signature algorithms: no trailing underscore */
    example("", 0);
    EXPECT("t13d1516h2_8daaf6152771_6d807ffa2a79", EX_RAW_AB);
    example("0a0a", 0);
    EXPECT("t13d1516h2_8daaf6152771_6d807ffa2a79", EX_RAW_AB);
    /* the order of signature algorithms matters */
    start("002f");
    ext_sigs("0804,0403");
    EXPECT("t12i0101", "t12i010100_002f_000d_0804,0403");
    /* not GREASE: 0a1a, 0a0b, 1a0a */
    start("0a1a,0a0b,1a0a");
    EXPECT("t12i0300", "t12i030000_0a0b,0a1a,1a0a_");
}

static void test_versions(void)
{
    static const struct { unsigned v; const char *s; } legacy[] = {
        { 0x0304, "t13" }, { 0x0303, "t12" }, { 0x0302, "t11" },
        { 0x0301, "t10" }, { 0x0300, "ts3" }, { 0x0002, "ts2" },
        { 0xfeff, "td1" }, { 0xfefd, "td2" }, { 0xfefc, "td3" },
        { 0x0305, "t00" }, { 0, "t00" }
    };
    size_t i;

    for (i = 0; i < sizeof(legacy) / sizeof(legacy[0]); i++) {
        start("002f");
        H.version = legacy[i].v;
        EXPECT(legacy[i].s, NULL);
    }
    start("002f"); ext_versions("0301,0304,0303"); EXPECT("t13", NULL);
    start("002f"); ext_versions("0302,0301"); EXPECT("t11", NULL);
    /* unknown highest, also with a known lower one; only GREASE; empty */
    start("002f"); ext_versions("0305,0304"); EXPECT("t00", NULL);
    start("002f"); ext_versions("7f1c"); EXPECT("t00", NULL);
    start("002f"); ext_versions("0a0a,1a1a"); EXPECT("t00", NULL);
    start("002f"); ext_versions(""); EXPECT("t00", NULL);
}

static void test_alpn(void)
{
    static const struct { const char *v; int n; const char *want; } t[] = {
        { "h2", 2, "h2" }, { "http/1.1", 8, "h1" }, { "x", 1, "xx" },
        { "Zz9", 3, "Z9" }, { "\xab", 1, "ab" }, { " ", 1, "20" },
        { "\xab\xcd", 2, "ad" }, { " a", 2, "21" }, { "0\xab", 2, "3b" },
        { "a ", 2, "60" }, { "01\xab\xcd", 4, "3d" },
        { "0\xab\xcd" "1", 4, "01" },
        { "/", 1, "2f" }, { ":", 1, "3a" }, { "@", 1, "40" }, { "[", 1, "5b" },
        { "`", 1, "60" }, { "{", 1, "7b" }, { "\0", 1, "00" },
        { "", 0, "00" }, { "", -1, "00" }
    };
    char want[16];
    size_t i;

    for (i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
        start("002f");
        ext_alpn(t[i].v, t[i].n, NULL, -1);
        snprintf(want, sizeof(want), "t12i0101%s_", t[i].want);
        EXPECT(want, NULL);
    }
    /* an empty first value is not skipped */
    start("002f"); ext_alpn("", 0, "h2", 2); EXPECT("t12i010100_", NULL);
    start("002f"); EXPECT("t12i010000_", NULL);
}

static void test_lists(void)
{
    static const int counts[] = { 9, 62, 63, 64, 65, 66, 98, 99, 100, 200 };
    char want[32];
    size_t k;
    int i, n;

    /* empty lists */
    start(""); H.no_ext_block = 1;
    EXPECT("t12i000000_000000000000_000000000000", "t12i000000__");
    start("");
    EXPECT("t12i000000_000000000000_000000000000", "t12i000000__");
    start("0a0a"); ext(0x2a2a, "", 0);
    EXPECT("t12i000000_000000000000_000000000000", "t12i000000__");
    start(""); ext(0, "x", 1); ext_alpn("h2", 2, NULL, -1);
    EXPECT("t12d0002h2_000000000000_000000000000", "t12d0002h2__");

    /* counts stop at 99; also around the size of the hash buffer */
    for (k = 0; k < sizeof(counts) / sizeof(counts[0]); k++) {
        n = counts[k];
        start("");
        for (i = 0; i < n; i++) {
            u16(&H.ciphers, 0x0001);
            ext(0x1234, "", 0);
        }
        snprintf(want, sizeof(want), "t12i%02d%02d00_", n > 99 ? 99 : n,
                 n > 99 ? 99 : n);
        EXPECT(want, NULL);
    }
    /* sha256 of "0001" joined 65 times, computed separately */
    start("");
    for (i = 0; i < 65; i++) {
        u16(&H.ciphers, 0x0001);
    }
    EXPECT("t12i650000_" "a86d51952a43" "_000000000000", NULL);

    /* SCSVs and experimental values count */
    start("00ff,5600,fe00,feff");
    EXPECT("t12i0400", "t12i040000_00ff,5600,fe00,feff_");

    /* repeated extensions */
    start("002f"); ext(0x9999, "a", 1); ext(0x0017, "", 0);
    ext(0x9999, "", 0); ext(0x9999, "a", 1);
    EXPECT("t12i0104", "t12i010400_002f_0017,9999,9999,9999");
    start("002f"); ext(0, "", 0); ext(0, "", 0); EXPECT("t12d0102", NULL);
    start("002f"); ext_alpn("h2", 2, NULL, -1); ext_alpn("h2", 2, NULL, -1);
    EXPECT_RC(JA4_RC_MALFORMED);
    start("002f"); ext_versions("0303"); ext_versions("0303");
    EXPECT_RC(JA4_RC_MALFORMED);
    start("002f"); ext_sigs("0403"); ext_sigs("0403");
    EXPECT_RC(JA4_RC_MALFORMED);
}

static void test_malformed(void)
{
    ja4_result_t res;
    size_t i, n;

    example(EX_SIGS, 1);
    finish();
    for (i = 0; i < M.n; i++) {
        CHECK(parse(M.b, i, 4096, &res) == JA4_RC_MALFORMED);
    }
    /* the same, with the length field adjusted to the truncated size */
    n = M.n;
    for (i = 4; i < n; i++) {
        unsigned char hi = M.b[2], lo = M.b[3];
        ja4_rc_t rc;

        M.b[2] = (unsigned char)((i - 4) >> 8);
        M.b[3] = (unsigned char)(i - 4);
        rc = parse(M.b, i, 4096, &res);
        /* Cutting off exactly the extension block leaves a valid hello. */
        CHECK(rc == (i == 4 + 2 + 32 + 33 + 2 + 34 + 2 ? JA4_RC_OK
                                                       : JA4_RC_MALFORMED));
        ja4_result_clear(&res);
        M.b[2] = hi;
        M.b[3] = lo;
    }
    /* trailing bytes, inside and outside the stated length */
    M.b[M.n] = 0;
    CHECK(parse(M.b, M.n + 1, 4096, &res) == JA4_RC_MALFORMED);
    M.b[3]++;
    CHECK(parse(M.b, M.n + 1, 4096, &res) == JA4_RC_MALFORMED);
    M.b[3]--;
    M.b[0] = 2;
    CHECK(parse(M.b, M.n, 4096, &res) == JA4_RC_MALFORMED);
    M.b[0] = 1;
    M.b[1] = 1;
    CHECK(parse(M.b, M.n, 4096, &res) == JA4_RC_MALFORMED);
    M.b[1] = 0;
    M.b[38] = 33;                               /* session id too long */
    CHECK(parse(M.b, M.n, 4096, &res) == JA4_RC_MALFORMED);

    start("002f"); u8(&H.ciphers, 1); EXPECT_RC(JA4_RC_MALFORMED);
    start("002f"); ext(0x002b, "\x03\x03\x04\x03", 4); EXPECT_RC(JA4_RC_MALFORMED);
    start("002f"); ext(0x002b, "\x02\x03\x04\x03", 4); EXPECT_RC(JA4_RC_MALFORMED);
    start("002f"); ext(0x002b, "", 0); EXPECT_RC(JA4_RC_MALFORMED);
    start("002f"); ext(0x000d, "\0\3\4\3\4", 5); EXPECT_RC(JA4_RC_MALFORMED);
    start("002f"); ext(0x000d, "\0\2\4\3\4", 5); EXPECT_RC(JA4_RC_MALFORMED);
    start("002f"); ext(0x0010, "\0\3\3h2", 5); EXPECT_RC(JA4_RC_MALFORMED);
    start("002f"); ext(0x0010, "\0\3\2h2x", 6); EXPECT_RC(JA4_RC_MALFORMED);
    start("002f"); ext(0x0010, "", 0); EXPECT_RC(JA4_RC_MALFORMED);
}

static void test_raw_limit_and_failures(void)
{
    ja4_result_t res;
    size_t n;
    int i;

    example(EX_SIGS, 0);
    finish();
    n = strlen(EX_RAW_AB "_" EX_SIGS);
    CHECK(parse(M.b, M.n, n, &res) == JA4_RC_OK);
    CHECK(res.raw && res.raw_len == n && !res.raw_oversize);
    ja4_result_clear(&res);
    CHECK(parse(M.b, M.n, n - 1, &res) == JA4_RC_OK);
    CHECK(!res.raw && res.raw_len == n && res.raw_oversize);
    CHECK(!strcmp(res.ja4, "t13d1516h2_8daaf6152771_e5627efa2ab1"));
    CHECK(parse(M.b, M.n, 0, &res) == JA4_RC_OK);
    CHECK(!res.raw && !res.raw_oversize);

    /* our own two allocations */
    for (i = 0; i < 2; i++) {
        ja4_rc_t rc;

        fail_malloc_at = i;
        rc = ja4_parse(M.b, M.n, 1, 4096, &res);
        fail_malloc_at = -1;
        CHECK(rc == JA4_RC_NOMEM);
        CHECK(!res.ja4[0] && !res.raw);
    }
    fail_digest = 1;
    CHECK(ja4_parse(M.b, M.n, 1, 4096, &res) == JA4_RC_HASH);
    fail_digest = 0;
    CHECK(!res.ja4[0] && !res.raw);

    /* largest ClientHello the module can be configured for */
    start("");
    for (i = 0; i < 32767; i++) {
        u16(&H.ciphers, (unsigned)i);
    }
    for (i = 0; i < 16000; i++) {
        ext(0x7777, "", 0);
    }
    finish();
    CHECK(parse(M.b, M.n, 1 << 20, &res) == JA4_RC_OK);
    CHECK(res.raw && strlen(res.raw) == res.raw_len);
    CHECK(!strncmp(res.ja4, "t12i9999", 8));
    ja4_result_clear(&res);
}

int main(void)
{
    test_example();
    test_versions();
    test_alpn();
    test_lists();
    test_malformed();
    test_raw_limit_and_failures();
    printf("%d checks, %d failures\n", checks, failures);
    return failures != 0;
}

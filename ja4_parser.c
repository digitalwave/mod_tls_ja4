/*
 * Copyright 2026 Digitalwave Hungary Ltd.
 * Author: Ervin Hegedus <airween@digitalwave.hu>
 * SPDX-License-Identifier: Apache-2.0
 */
#include "ja4_parser.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/evp.h>

#define HS_CLIENT_HELLO        1
#define HS_HEADER_LEN          4
#define RANDOM_LEN             32
#define SESSION_ID_MAX         32

#define EXT_SNI                0x0000
#define EXT_SIG_ALGS           0x000d
#define EXT_ALPN               0x0010
#define EXT_SUPPORTED_VERSIONS 0x002b

#define HASH_CHARS             12

static const char hexdigits[] = "0123456789abcdef";

/* A bounds-checked view of the input. */
typedef struct {
    const unsigned char *p;
    size_t left;
} view_t;

static int get_bytes(view_t *v, size_t n, view_t *out)
{
    if (v->left < n) {
        return 0;
    }
    out->p = v->p;
    out->left = n;
    v->p += n;
    v->left -= n;
    return 1;
}

static int get_u8(view_t *v, unsigned int *out)
{
    view_t b;

    if (!get_bytes(v, 1, &b)) {
        return 0;
    }
    *out = b.p[0];
    return 1;
}

static int get_u16(view_t *v, unsigned int *out)
{
    view_t b;

    if (!get_bytes(v, 2, &b)) {
        return 0;
    }
    *out = ((unsigned int)b.p[0] << 8) | b.p[1];
    return 1;
}

/* A vector with a one-byte or two-byte length in front. */
static int get_vec8(view_t *v, view_t *out)
{
    unsigned int n;

    return get_u8(v, &n) && get_bytes(v, n, out);
}

static int get_vec16(view_t *v, view_t *out)
{
    unsigned int n;

    return get_u16(v, &n) && get_bytes(v, n, out);
}

static int is_grease(unsigned int v)
{
    return (v & 0x0f0f) == 0x0a0a && (v >> 8) == (v & 0xff);
}

static int is_alnum(unsigned char c)
{
    return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z')
           || (c >= 'a' && c <= 'z');
}

static int cmp_u16(const void *a, const void *b)
{
    uint16_t x = *(const uint16_t *)a, y = *(const uint16_t *)b;

    return (x > y) - (x < y);
}

static const char *version_str(unsigned int v)
{
    switch (v) {
    case 0x0304: return "13";
    case 0x0303: return "12";
    case 0x0302: return "11";
    case 0x0301: return "10";
    case 0x0300: return "s3";
    case 0x0002: return "s2";
    case 0xfeff: return "d1";
    case 0xfefd: return "d2";
    case 0xfefc: return "d3";
    default:     return "00";
    }
}

/* Append the non-GREASE values of v, which must hold whole 16-bit values. */
static void collect_u16(view_t v, uint16_t *list, size_t *n)
{
    unsigned int val;

    while (get_u16(&v, &val)) {
        if (!is_grease(val)) {
            list[(*n)++] = (uint16_t)val;
        }
    }
}

static void put_hex4(char *out, uint16_t v)
{
    out[0] = hexdigits[v >> 12];
    out[1] = hexdigits[(v >> 8) & 0xf];
    out[2] = hexdigits[(v >> 4) & 0xf];
    out[3] = hexdigits[v & 0xf];
}

/* Length of "xxxx,xxxx,..." for n values; n is below 2^24, see ja4_parse(). */
static size_t list_len(size_t n)
{
    return n ? n * 5 - 1 : 0;
}

static char *put_list(char *out, const uint16_t *list, size_t n)
{
    size_t i;

    for (i = 0; i < n; i++) {
        if (i) {
            *out++ = ',';
        }
        put_hex4(out, list[i]);
        out += 4;
    }
    return out;
}

static int hash_list(EVP_MD_CTX *ctx, const uint16_t *list, size_t n)
{
    char buf[5 * 64];
    size_t i, used = 0;

    for (i = 0; i < n; i++) {
        if (i) {
            buf[used++] = ',';
        }
        put_hex4(buf + used, list[i]);
        used += 4;
        if (used > sizeof(buf) - 5) {
            if (EVP_DigestUpdate(ctx, buf, used) != 1) {
                return 0;
            }
            used = 0;
        }
    }
    return used == 0 || EVP_DigestUpdate(ctx, buf, used) == 1;
}

/* Truncated SHA-256 of "a" or, if b is not empty, of "a_b". */
static ja4_rc_t hash_lists(const uint16_t *a, size_t na,
                           const uint16_t *b, size_t nb, char *out)
{
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int mdlen = 0;
    EVP_MD_CTX *ctx;
    int ok, i;

    if (na == 0) {
        memset(out, '0', HASH_CHARS);
        return JA4_RC_OK;
    }
    ctx = EVP_MD_CTX_new();
    if (!ctx) {
        return JA4_RC_NOMEM;
    }
    ok = EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) == 1
         && hash_list(ctx, a, na)
         && (nb == 0 || (EVP_DigestUpdate(ctx, "_", 1) == 1
                         && hash_list(ctx, b, nb)))
         && EVP_DigestFinal_ex(ctx, md, &mdlen) == 1
         && mdlen >= HASH_CHARS / 2;
    EVP_MD_CTX_free(ctx);
    if (!ok) {
        return JA4_RC_HASH;
    }
    for (i = 0; i < HASH_CHARS / 2; i++) {
        out[2 * i] = hexdigits[md[i] >> 4];
        out[2 * i + 1] = hexdigits[md[i] & 0xf];
    }
    return JA4_RC_OK;
}

static int parse_versions(view_t ext, unsigned int *version)
{
    view_t list;
    unsigned int v, best = 0;

    if (!get_vec8(&ext, &list) || ext.left || list.left % 2) {
        return 0;
    }
    while (get_u16(&list, &v)) {
        if (!is_grease(v) && v > best) {
            best = v;
        }
    }
    *version = best;        /* 0, hence "00", if there was only GREASE */
    return 1;
}

static int parse_alpn(view_t ext, char out[2])
{
    view_t list, name, first = { NULL, 0 };
    unsigned char a, z;
    int n = 0;

    if (!get_vec16(&ext, &list) || ext.left) {
        return 0;
    }
    while (list.left) {
        if (!get_vec8(&list, &name)) {
            return 0;
        }
        if (n++ == 0) {
            first = name;
        }
    }
    if (first.left == 0) {
        return 1;           /* keep "00" */
    }
    a = first.p[0];
    z = first.p[first.left - 1];
    if (is_alnum(a) && is_alnum(z)) {
        out[0] = (char)a;
        out[1] = (char)z;
    }
    else {
        out[0] = hexdigits[a >> 4];
        out[1] = hexdigits[z & 0xf];
    }
    return 1;
}

static void put_count(char *out, size_t n)
{
    if (n > 99) {
        n = 99;
    }
    out[0] = (char)('0' + n / 10);
    out[1] = (char)('0' + n % 10);
}

ja4_rc_t ja4_parse(const unsigned char *msg, size_t len, int want_raw,
                   size_t max_raw, ja4_result_t *res)
{
    view_t v, skip, ciphers, exts, ext, sigs = { NULL, 0 };
    unsigned int type, version, hi, lo;
    unsigned int seen_versions = 0, seen_alpn = 0, seen_sigs = 0, sni = 0;
    uint16_t *list, *ext_list, *sig_list;
    size_t nciphers = 0, nexts = 0, nsigs = 0, ext_count = 0;
    char alpn[2] = { '0', '0' };
    char *p;
    ja4_rc_t rc = JA4_RC_MALFORMED;

    memset(res, 0, sizeof(*res));

    v.p = msg;
    v.left = len;
    if (!get_u8(&v, &type) || type != HS_CLIENT_HELLO
        || !get_u8(&v, &hi) || !get_u16(&v, &lo)
        || v.left != (((size_t)hi << 16) | lo)) {
        return JA4_RC_MALFORMED;
    }
    if (!get_u16(&v, &version)
        || !get_bytes(&v, RANDOM_LEN, &skip)
        || !get_vec8(&v, &skip) || skip.left > SESSION_ID_MAX
        || !get_vec16(&v, &ciphers) || ciphers.left % 2
        || !get_vec8(&v, &skip)) {          /* compression methods */
        return JA4_RC_MALFORMED;
    }
    exts.p = v.p;
    exts.left = 0;
    if (v.left && (!get_vec16(&v, &exts) || v.left)) {
        return JA4_RC_MALFORMED;
    }

    /* Every value taken from the message occupies at least two bytes of it,
     * so len / 2 entries are enough for the three lists together. */
    list = malloc((len / 2) * sizeof(*list));
    if (!list) {
        return JA4_RC_NOMEM;
    }
    collect_u16(ciphers, list, &nciphers);

    ext_list = list + nciphers;
    while (exts.left) {
        if (!get_u16(&exts, &type) || !get_vec16(&exts, &ext)) {
            goto done;
        }
        if (is_grease(type)) {
            continue;
        }
        ext_count++;
        switch (type) {
        case EXT_SNI:
            sni = 1;
            continue;
        case EXT_ALPN:
            if (seen_alpn++ || !parse_alpn(ext, alpn)) {
                goto done;
            }
            continue;
        case EXT_SUPPORTED_VERSIONS:
            if (seen_versions++ || !parse_versions(ext, &version)) {
                goto done;
            }
            break;
        case EXT_SIG_ALGS:
            if (seen_sigs++ || !get_vec16(&ext, &sigs) || ext.left
                || sigs.left % 2) {
                goto done;
            }
            break;
        default:
            break;
        }
        ext_list[nexts++] = (uint16_t)type;
    }
    sig_list = ext_list + nexts;
    collect_u16(sigs, sig_list, &nsigs);

    qsort(list, nciphers, sizeof(*list), cmp_u16);
    qsort(ext_list, nexts, sizeof(*ext_list), cmp_u16);

    p = res->ja4;
    *p++ = 't';
    memcpy(p, version_str(version), 2);
    p += 2;
    *p++ = sni ? 'd' : 'i';
    put_count(p, nciphers);
    p += 2;
    put_count(p, ext_count);
    p += 2;
    memcpy(p, alpn, 2);
    p += 2;
    *p++ = '_';
    rc = hash_lists(list, nciphers, NULL, 0, p);
    if (rc != JA4_RC_OK) {
        goto done;
    }
    p += HASH_CHARS;
    *p++ = '_';
    rc = hash_lists(ext_list, nexts, sig_list, nsigs, p);
    if (rc != JA4_RC_OK) {
        goto done;
    }

    if (want_raw) {
        /* A handshake message is below 2^24 + 4 bytes, so the lists have less
         * than 2^23 + 2 entries and this sum fits even a 32-bit size_t. */
        res->raw_len = 10 + 1 + list_len(nciphers) + 1 + list_len(nexts)
                       + (nsigs ? 1 + list_len(nsigs) : 0);
        if (res->raw_len > max_raw) {
            res->raw_oversize = 1;
        }
        else {
            res->raw = malloc(res->raw_len + 1);
            if (!res->raw) {
                rc = JA4_RC_NOMEM;
                goto done;
            }
            memcpy(res->raw, res->ja4, 11);
            p = put_list(res->raw + 11, list, nciphers);
            *p++ = '_';
            p = put_list(p, ext_list, nexts);
            if (nsigs) {
                *p++ = '_';
                p = put_list(p, sig_list, nsigs);
            }
            *p = '\0';
        }
    }

done:
    free(list);
    if (rc != JA4_RC_OK) {
        ja4_result_clear(res);
    }
    return rc;
}

void ja4_result_clear(ja4_result_t *res)
{
    free(res->raw);
    memset(res, 0, sizeof(*res));
}

const char *ja4_rc_str(ja4_rc_t rc)
{
    switch (rc) {
    case JA4_RC_OK:        return "ok";
    case JA4_RC_MALFORMED: return "malformed ClientHello";
    case JA4_RC_NOMEM:     return "out of memory";
    case JA4_RC_HASH:      return "SHA-256 failed";
    }
    return "unknown error";
}

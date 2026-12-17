/*
 * Copyright 2026 Digitalwave Hungary Ltd.
 * Author: Ervin Hegedus <airween@digitalwave.hu>
 * SPDX-License-Identifier: Apache-2.0
 *
 * Test only: a minimal TLS 1.2 client (RSA key exchange, AES-128-GCM) that can
 * send hellos no TLS library would. It authenticates nothing.
 *
 *   tls12_client PORT repeat|noext|v2 PATH
 *
 * Answers one HelloRequest (renegotiation), then asks for /dump as well on the
 * same connection, and reports the renegotiation at the end.
 * Prints "hello <hex of the handshake message>" (not for v2), an empty line
 * and the HTTP response.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

typedef unsigned char u8;

static int sock;
static u8 hs[65536];                /* handshake transcript */
static size_t hs_len;
static u8 ckey[16], skey[16], civ[4], siv[4];
static unsigned long long cseq, sseq;
static int enc_out, enc_in;

static void die(const char *what)
{
    fprintf(stderr, "tls12_client: %s\n", what);
    exit(1);
}
#define OK(x) do { if (!(x)) die(#x); } while (0)

static void send_all(const u8 *p, size_t n)
{
    OK(send(sock, p, n, MSG_NOSIGNAL) == (ssize_t)n);
}

static int recv_all(u8 *p, size_t n)
{
    while (n) {
        ssize_t r = recv(sock, p, n, 0);

        if (r <= 0) {
            return 0;
        }
        p += r;
        n -= (size_t)r;
    }
    return 1;
}

static void prf(const u8 *secret, size_t slen, const char *label,
                const u8 *seed, size_t seedlen, u8 *out, size_t outlen)
{
    u8 ls[256], a[32], in[32 + 256], block[32];
    size_t n = strlen(label), i;
    unsigned int l;

    memcpy(ls, label, n);
    memcpy(ls + n, seed, seedlen);
    n += seedlen;
    OK(HMAC(EVP_sha256(), secret, (int)slen, ls, n, a, &l));
    while (outlen) {
        memcpy(in, a, 32);
        memcpy(in + 32, ls, n);
        OK(HMAC(EVP_sha256(), secret, (int)slen, in, 32 + n, block, &l));
        for (i = 0; i < 32 && outlen; i++, outlen--) {
            *out++ = block[i];
        }
        memcpy(in, a, 32);
        OK(HMAC(EVP_sha256(), secret, (int)slen, in, 32, a, &l));
    }
}

static void make_aad(u8 *aad, unsigned long long seq, int type, size_t len)
{
    int i;

    for (i = 0; i < 8; i++) {
        aad[i] = (u8)(seq >> (56 - 8 * i));
    }
    aad[8] = (u8)type;
    aad[9] = aad[10] = 3;
    aad[11] = (u8)(len >> 8);
    aad[12] = (u8)len;
}

static void send_record(int type, const u8 *p, size_t n)
{
    u8 rec[5 + 8 + 4096 + 16], iv[12], aad[13];
    size_t len = n;
    int l;

    OK(n <= 4096);
    rec[0] = (u8)type;
    rec[1] = rec[2] = 3;
    if (!enc_out) {
        memcpy(rec + 5, p, n);
    }
    else {
        EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();

        make_aad(aad, cseq++, type, n);
        memcpy(rec + 5, aad, 8);
        memcpy(iv, civ, 4);
        memcpy(iv + 4, aad, 8);
        OK(EVP_EncryptInit_ex(c, EVP_aes_128_gcm(), NULL, ckey, iv));
        OK(EVP_EncryptUpdate(c, NULL, &l, aad, 13));
        OK(EVP_EncryptUpdate(c, rec + 13, &l, p, (int)n));
        OK(EVP_EncryptFinal_ex(c, rec + 13 + l, &l));
        OK(EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, 16, rec + 13 + n));
        EVP_CIPHER_CTX_free(c);
        len = 8 + n + 16;
    }
    rec[3] = (u8)(len >> 8);
    rec[4] = (u8)len;
    send_all(rec, 5 + len);
}

/* Returns the record type, or -1 at the end of the stream. */
static int recv_record(u8 *out, size_t *n)
{
    static u8 rec[65536];
    u8 hdr[5], iv[12], aad[13];
    size_t len;
    int l;

    if (!recv_all(hdr, 5)) {
        return -1;
    }
    len = ((size_t)hdr[3] << 8) | hdr[4];
    if (!recv_all(rec, len)) {
        return -1;
    }
    if (!enc_in) {
        memcpy(out, rec, len);
        *n = len;
    }
    else {
        EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();

        OK(len >= 24);
        *n = len - 24;
        make_aad(aad, sseq++, hdr[0], *n);
        memcpy(iv, siv, 4);
        memcpy(iv + 4, rec, 8);
        OK(EVP_DecryptInit_ex(c, EVP_aes_128_gcm(), NULL, skey, iv));
        OK(EVP_DecryptUpdate(c, NULL, &l, aad, 13));
        OK(EVP_DecryptUpdate(c, out, &l, rec + 8, (int)*n));
        OK(EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, 16, rec + 8 + *n));
        OK(EVP_DecryptFinal_ex(c, out + l, &l) == 1);
        EVP_CIPHER_CTX_free(c);
    }
    return hdr[0];
}

static void add_hs(const u8 *p, size_t n)
{
    OK(hs_len + n <= sizeof(hs));
    memcpy(hs + hs_len, p, n);
    hs_len += n;
}

static u8 verify_data[12];          /* of the last client Finished */
static u8 pending[131072];          /* unread handshake bytes */
static size_t pend_len;

static size_t build_hello(u8 *m, const u8 *random, int repeat, int reneg)
{
    /* unknown 0x9999 three times, around signature_algorithms */
    static const u8 exts[] = {
        0x99, 0x99, 0, 1, 'a',
        0x00, 0x0d, 0, 6, 0, 4, 4, 1, 8, 4,
        0x99, 0x99, 0, 0,
        0x99, 0x99, 0, 1, 'a'
    };
    u8 *p = m + 4;
    size_t n;

    *p++ = 3; *p++ = 3;
    memcpy(p, random, 32); p += 32;
    *p++ = 0;
    memcpy(p, "\0\4\0\x9c\0\xff\1\0", 8); p += 8;
    if (repeat) {
        *p++ = 0; *p++ = sizeof(exts);
        memcpy(p, exts, sizeof(exts)); p += sizeof(exts);
    }
    if (reneg) {            /* renegotiation_info, signature_algorithms */
        memcpy(p, "\0\x1b\xff\1\0\x0d\x0c", 7); p += 7;
        memcpy(p, verify_data, 12); p += 12;
        memcpy(p, "\0\x0d\0\6\0\4\4\1\x08\4", 10); p += 10;
        /* the signalling value is for first handshakes only */
        m[4 + 2 + 32 + 1 + 4] = 0;
        m[4 + 2 + 32 + 1 + 5] = 0x9c;
    }
    n = (size_t)(p - m) - 4;
    m[0] = 1; m[1] = 0; m[2] = (u8)(n >> 8); m[3] = (u8)n;
    return n + 4;
}

/* The next handshake message, header included; valid until the next call. */
static u8 *next_msg(size_t *len)
{
    static u8 msg[65536], rec[65536];
    size_t n, ml;

    for (;;) {
        if (pend_len >= 4) {
            ml = 4 + (((size_t)pending[1] << 16) | ((size_t)pending[2] << 8)
                      | pending[3]);
            OK(ml <= sizeof(msg));
            if (pend_len >= ml) {
                memcpy(msg, pending, ml);
                pend_len -= ml;
                memmove(pending, pending + ml, pend_len);
                *len = ml;
                return msg;
            }
        }
        {
            int type = recv_record(rec, &n);

            if (type == 21) {
                fprintf(stderr, "alert %d\n", rec[1]);
            }
            OK(type == 22 && pend_len + n <= sizeof(pending));
        }
        memcpy(pending + pend_len, rec, n);
        pend_len += n;
    }
}

static void handshake(const char *mode, int reneg)
{
    static u8 buf[65536];
    u8 crandom[32], srandom_[32], seed[64], pms[48], ms[48], kb[40], h[32];
    size_t n, elen, i;
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *pc;
    int done = 0, want_cert = 0;

    hs_len = 0;
    OK(RAND_bytes(crandom, 32) == 1);
    if (!reneg && !strcmp(mode, "v2")) {
        static const u8 head[] = { 1, 3, 3, 0, 6, 0, 0, 0, 32,
                                   0, 0, 0x9c, 0, 0, 0xff };

        n = sizeof(head) + 32;
        buf[0] = 0x80;
        buf[1] = (u8)n;
        memcpy(buf + 2, head, sizeof(head));
        memcpy(buf + 2 + sizeof(head), crandom, 32);
        send_all(buf, 2 + n);
        add_hs(buf + 2, n);
    }
    else {
        n = build_hello(buf, crandom, !reneg && !strcmp(mode, "repeat"),
                        reneg);
        if (!reneg) {
            printf("hello ");
            for (i = 0; i < n; i++) {
                printf("%02x", buf[i]);
            }
            printf("\n");
        }
        add_hs(buf, n);
        send_record(22, buf, n);
    }

    while (!done) {
        u8 *m = next_msg(&n);

        add_hs(m, n);
        switch (m[0]) {
        case 2:
            memcpy(srandom_, m + 6, 32);
            break;
        case 11: {
            const u8 *p = m + 4 + 3 + 3;
            long cl = ((long)m[7] << 16) | ((long)m[8] << 8) | m[9];
            X509 *x = d2i_X509(NULL, &p, cl);

            OK(x && (key = X509_get_pubkey(x)));
            X509_free(x);
            break;
        }
        case 13:
            want_cert = 1;
            break;
        case 14:
            done = 1;
            break;
        }
    }
    OK(key);

    if (want_cert) {                        /* an empty certificate list */
        memcpy(buf, "\x0b\0\0\3\0\0\0", 7);
        add_hs(buf, 7);
        send_record(22, buf, 7);
    }

    /* ClientKeyExchange */
    OK(RAND_bytes(pms, 48) == 1);
    pms[0] = pms[1] = 3;
    pc = EVP_PKEY_CTX_new(key, NULL);
    OK(EVP_PKEY_encrypt_init(pc) == 1);
    OK(EVP_PKEY_CTX_set_rsa_padding(pc, RSA_PKCS1_PADDING) == 1);
    elen = sizeof(buf) - 6;
    OK(EVP_PKEY_encrypt(pc, buf + 6, &elen, pms, 48) == 1);
    EVP_PKEY_CTX_free(pc);
    EVP_PKEY_free(key);
    buf[0] = 16; buf[1] = 0;
    buf[2] = (u8)((elen + 2) >> 8); buf[3] = (u8)(elen + 2);
    buf[4] = (u8)(elen >> 8); buf[5] = (u8)elen;
    add_hs(buf, elen + 6);
    send_record(22, buf, elen + 6);

    memcpy(seed, crandom, 32);
    memcpy(seed + 32, srandom_, 32);
    prf(pms, 48, "master secret", seed, 64, ms, 48);
    memcpy(seed, srandom_, 32);
    memcpy(seed + 32, crandom, 32);
    prf(ms, 48, "key expansion", seed, 64, kb, 40);

    send_record(20, (const u8 *)"\1", 1);
    memcpy(ckey, kb, 16);
    memcpy(civ, kb + 32, 4);
    cseq = 0;
    enc_out = 1;
    OK(EVP_Digest(hs, hs_len, h, NULL, EVP_sha256(), NULL));
    memcpy(buf, "\x14\0\0\x0c", 4);
    prf(ms, 48, "client finished", h, 32, verify_data, 12);
    memcpy(buf + 4, verify_data, 12);
    send_record(22, buf, 16);

    OK(recv_record(buf, &n) == 20);
    memcpy(skey, kb + 16, 16);
    memcpy(siv, kb + 36, 4);
    sseq = 0;
    enc_in = 1;
    OK(recv_record(buf, &n) == 22 && n == 16 && buf[0] == 20);
}

int main(int argc, char **argv)
{
    static u8 buf[65536];
    struct sockaddr_in sa;
    struct timeval tv = { 10, 0 };
    char req[512];
    int type, renegotiated = 0, again = 0;
    size_t n;

    if (argc != 4) {
        die("usage: tls12_client PORT repeat|noext|v2 PATH");
    }
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((unsigned short)atoi(argv[1]));
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sock = socket(AF_INET, SOCK_STREAM, 0);
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    OK(connect(sock, (struct sockaddr *)&sa, sizeof(sa)) == 0);

    handshake(argv[2], 0);
    printf("\n");
    n = (size_t)snprintf(req, sizeof(req), "GET %s HTTP/1.1\r\nHost: x.test\r\n"
                         "%s\r\n", argv[3], strcmp(argv[3], "/reneg")
                         ? "Connection: close\r\n" : "");
    send_record(23, (u8 *)req, n);
    while ((type = recv_record(buf, &n)) == 22 || type == 23) {
        if (type == 23) {
            fwrite(buf, 1, n, stdout);
            if (renegotiated && !again) {
                again = 1;
                n = (size_t)snprintf(req, sizeof(req), "GET /dump HTTP/1.1\r\n"
                                     "Host: x.test\r\n"
                                     "Connection: close\r\n\r\n");
                send_record(23, (u8 *)req, n);
            }
        }
        else if (n == 4 && buf[0] == 0 && !renegotiated) {
            renegotiated = 1;
            handshake(argv[2], 1);
        }
    }
    printf("\nrenegotiated=%d\n", renegotiated);
    close(sock);
    return 0;
}

/*
 * Copyright 2026 Digitalwave Hungary Ltd.
 * Author: Ervin Hegedus <airween@digitalwave.hu>
 * SPDX-License-Identifier: Apache-2.0
 *
 * Test only: linked into mod_tls_ja4_fault.so with --wrap. The environment
 * variable JA4_FAULT names the call that fails: digest, index or exdata.
 */
#include <stdlib.h>
#include <string.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>

int __real_EVP_DigestFinal_ex(EVP_MD_CTX *c, unsigned char *md, unsigned *n);
int __wrap_EVP_DigestFinal_ex(EVP_MD_CTX *c, unsigned char *md, unsigned *n);
int __real_CRYPTO_get_ex_new_index(int class_index, long argl, void *argp,
                                   CRYPTO_EX_new *n, CRYPTO_EX_dup *d,
                                   CRYPTO_EX_free *f);
int __wrap_CRYPTO_get_ex_new_index(int class_index, long argl, void *argp,
                                   CRYPTO_EX_new *n, CRYPTO_EX_dup *d,
                                   CRYPTO_EX_free *f);
int __real_SSL_set_ex_data(SSL *ssl, int idx, void *data);
int __wrap_SSL_set_ex_data(SSL *ssl, int idx, void *data);

static int fails(const char *what)
{
    const char *v = getenv("JA4_FAULT");

    return v && !strcmp(v, what);
}

int __wrap_EVP_DigestFinal_ex(EVP_MD_CTX *c, unsigned char *md, unsigned *n)
{
    return fails("digest") ? 0 : __real_EVP_DigestFinal_ex(c, md, n);
}

int __wrap_CRYPTO_get_ex_new_index(int class_index, long argl, void *argp,
                                   CRYPTO_EX_new *n, CRYPTO_EX_dup *d,
                                   CRYPTO_EX_free *f)
{
    return fails("index") ? -1 : __real_CRYPTO_get_ex_new_index(class_index,
                                                                argl, argp, n,
                                                                d, f);
}

int __wrap_SSL_set_ex_data(SSL *ssl, int idx, void *data)
{
    return fails("exdata") ? 0 : __real_SSL_set_ex_data(ssl, idx, data);
}

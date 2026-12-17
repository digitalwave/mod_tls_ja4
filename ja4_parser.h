/*
 * Copyright 2026 Digitalwave Hungary Ltd.
 * Author: Ervin Hegedus <airween@digitalwave.hu>
 * SPDX-License-Identifier: Apache-2.0
 *
 * JA4 fingerprint of a TLS ClientHello. No httpd dependency.
 */
#ifndef JA4_PARSER_H
#define JA4_PARSER_H

#include <stddef.h>

/* "t13d1516h2" + "_" + 12 hex digits + "_" + 12 hex digits */
#define JA4_LEN 36

typedef enum {
    JA4_RC_OK = 0,
    JA4_RC_MALFORMED,
    JA4_RC_NOMEM,
    JA4_RC_HASH
} ja4_rc_t;

typedef struct {
    char ja4[JA4_LEN + 1];
    char *raw;              /* NULL unless requested and within the limit */
    size_t raw_len;         /* set whenever the raw form was requested */
    int raw_oversize;       /* requested, but raw_len is above the limit */
} ja4_result_t;

/*
 * msg is one complete handshake message: type, 24-bit length, body; no record
 * header. max_raw limits the raw form, without its terminating NUL. On any
 * return value other than JA4_RC_OK the result is zeroed and owns nothing.
 */
ja4_rc_t ja4_parse(const unsigned char *msg, size_t len, int want_raw,
                   size_t max_raw, ja4_result_t *res);

void ja4_result_clear(ja4_result_t *res);

const char *ja4_rc_str(ja4_rc_t rc);

#endif

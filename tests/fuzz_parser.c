/*
 * Copyright 2026 Digitalwave Hungary Ltd.
 * Author: Ervin Hegedus <airween@digitalwave.hu>
 * SPDX-License-Identifier: Apache-2.0
 *
 * libFuzzer target. The input is a ClientHello handshake message; the length
 * field is fixed up in a second pass, so that mutations reach the extensions.
 */
#include "../ja4_parser.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static void run(const uint8_t *data, size_t size)
{
    static const size_t limits[] = { 0, 128, 1 << 20 };
    size_t i;

    for (i = 0; i < 3; i++) {
        ja4_result_t res;
        ja4_rc_t rc = ja4_parse(data, size, limits[i] != 0, limits[i], &res);

        if (rc != JA4_RC_OK) {
            if (res.raw || res.ja4[0]) {
                abort();
            }
            continue;
        }
        if (strlen(res.ja4) != JA4_LEN
            || (res.raw && strlen(res.raw) != res.raw_len)
            || (limits[i] && !res.raw == !res.raw_oversize)) {
            abort();
        }
        ja4_result_clear(&res);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    uint8_t *copy;

    run(data, size);
    if (size < 4 || size > 0xffffff) {
        return 0;
    }
    copy = malloc(size);
    if (!copy) {
        return 0;
    }
    memcpy(copy, data, size);
    copy[0] = 1;
    copy[1] = (uint8_t)((size - 4) >> 16);
    copy[2] = (uint8_t)((size - 4) >> 8);
    copy[3] = (uint8_t)(size - 4);
    run(copy, size);
    free(copy);
    return 0;
}

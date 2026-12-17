# Copyright 2026 Digitalwave Hungary Ltd.
# Author: Ervin Hegedus <airween@digitalwave.hu>
# SPDX-License-Identifier: Apache-2.0
"""JA4 of a ClientHello handshake message, written from the FoxIO text only to
cross-check the C parser in the integration tests. Well-formed input only."""
import hashlib


def _u16s(data):
    vals = [data[i] << 8 | data[i + 1] for i in range(0, len(data), 2)]
    return [v for v in vals if v not in GREASE]


GREASE = {0x0a0a + 0x1010 * i for i in range(16)}
VERSIONS = {0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10"}


def ja4(msg):
    """Returns (ja4, raw)."""
    assert msg[0] == 1 and int.from_bytes(msg[1:4], "big") == len(msg) - 4
    version = msg[4] << 8 | msg[5]
    pos = 38
    pos += 1 + msg[pos]
    n = msg[pos] << 8 | msg[pos + 1]
    ciphers = _u16s(msg[pos + 2:pos + 2 + n])
    pos += 2 + n
    pos += 1 + msg[pos]
    pos += 2
    exts = []
    while pos < len(msg):
        etype = msg[pos] << 8 | msg[pos + 1]
        n = msg[pos + 2] << 8 | msg[pos + 3]
        exts.append((etype, msg[pos + 4:pos + 4 + n]))
        pos += 4 + n
    exts = [e for e in exts if e[0] not in GREASE]
    by_type = dict(exts)
    if 0x2b in by_type:
        version = max(_u16s(by_type[0x2b][1:]), default=0)
    alpn = "00"
    if 0x10 in by_type:
        first = by_type[0x10][3:3 + by_type[0x10][2]]
        ends = chr(first[0]) + chr(first[-1])
        alpn = ends if ends.isascii() and ends.isalnum() \
            else first.hex()[0] + first.hex()[-1]
    sigs = _u16s(by_type[0x0d][2:]) if 0x0d in by_type else []

    def text(vals):
        return ",".join("%04x" % v for v in vals)

    def digest(s):
        return hashlib.sha256(s.encode()).hexdigest()[:12] if s else "0" * 12

    a = "t%s%s%02d%02d%s" % (VERSIONS.get(version, "00"),
                             "d" if 0 in by_type else "i",
                             min(len(ciphers), 99), min(len(exts), 99), alpn)
    b = text(sorted(ciphers))
    c = text(sorted(t for t, _ in exts if t not in (0, 0x10)))
    if sigs:
        c += "_" + text(sigs)
    return "_".join((a, digest(b), digest(c))), "_".join((a, b, c))

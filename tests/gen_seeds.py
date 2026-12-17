# Copyright 2026 Digitalwave Hungary Ltd.
# Author: Ervin Hegedus <airween@digitalwave.hu>
# SPDX-License-Identifier: Apache-2.0
"""Write seed ClientHellos for the fuzzer: valid, but unusual."""
import os
import sys


def vec8(b):
    return bytes([len(b)]) + b


def vec16(b):
    return len(b).to_bytes(2, "big") + b


def u16s(*vals):
    return b"".join(v.to_bytes(2, "big") for v in vals)


def hello(ciphers=(0x1301, 0x002f), exts=(), version=0x0303, sid=b"", block=True):
    body = u16s(version) + bytes(range(32)) + vec8(sid)
    body += vec16(u16s(*ciphers)) + vec8(b"\0")
    if block:
        body += vec16(b"".join(u16s(t) + vec16(d) for t, d in exts))
    return b"\1" + len(body).to_bytes(3, "big") + body


def alpn(*names):
    return (0x10, vec16(b"".join(vec8(n) for n in names)))


def versions(*vals):
    return (0x2b, vec8(u16s(*vals)))


def sigs(*vals):
    return (0x0d, vec16(u16s(*vals)))


SNI = (0, vec16(b"\0" + vec16(b"a.test")))
SEEDS = {
    "usual": hello(exts=[SNI, alpn(b"h2", b"http/1.1"), versions(0x304, 0x303),
                         sigs(0x403, 0x804), (0x17, b"")], sid=b"s" * 32),
    "grease": hello((0x0a0a, 0x1301), [(0x1a1a, b""), versions(0x2a2a, 0x304),
                                       sigs(0x3a3a, 0x403), (0xfafa, b"\0")]),
    "only_grease_versions": hello(exts=[versions(0x0a0a, 0x1a1a)]),
    "future_version": hello(exts=[versions(0x305, 0x304)]),
    "no_ext_block": hello(block=False, version=0x301),
    "empty_ext_block": hello(()),
    "sni_alpn_only": hello(exts=[SNI, alpn(b"h2")]),
    "alpn_empty_first": hello(exts=[alpn(b"", b"h2")]),
    "alpn_no_value": hello(exts=[alpn()]),
    "alpn_binary": hello(exts=[alpn(b"0\xab"), sigs()]),
    "alpn_one_byte": hello(exts=[alpn(b"x")]),
    "repeated_unknown": hello(exts=[(0x9999, b"a"), (0x9999, b""), (0x9999, b"a")]),
    "many": hello(range(150), [(0x7000 + i, b"") for i in range(120)]),
}

for name, data in SEEDS.items():
    with open(os.path.join(sys.argv[1], name), "wb") as f:
        f.write(data)

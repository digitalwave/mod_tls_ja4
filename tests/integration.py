# Copyright 2026 Digitalwave Hungary Ltd.
# Author: Ervin Hegedus <airween@digitalwave.hu>
# SPDX-License-Identifier: Apache-2.0
"""Integration tests: private, unprivileged httpd instances on loopback.

Run through "make integration". Expected fingerprints come from ja4ref.py,
applied to the bytes that a relay saw the client send.
"""
import http.client
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ja4ref  # noqa: E402

ROOT = os.getcwd()
BUILD = os.path.join(ROOT, os.environ.get("BUILD", "build"))
APXS = os.environ.get("APXS", "apxs")


def apxs(name):
    return subprocess.run([APXS, "-q", name], capture_output=True, text=True,
                          check=True).stdout.strip()


MODDIR = apxs("LIBEXECDIR")
HTTPD = os.path.join(apxs("SBINDIR"), apxs("PROGNAME"))
STATIC = subprocess.run([HTTPD, "-l"], capture_output=True, text=True).stdout
OPENSSL = subprocess.run(["openssl", "version"], capture_output=True,
                         text=True).stdout.split()[1]
MODULE = os.environ.get("MODULE",
                        os.path.join(ROOT, ".libs", "mod_tls_ja4.so"))
# Preloaded into httpd only, for "make integration-asan"
PRELOAD = os.environ.get("HTTPD_PRELOAD")


def httpd_env():
    if not PRELOAD:
        return None
    return dict(os.environ, LD_PRELOAD=PRELOAD, ASAN_OPTIONS="detect_leaks=0")

FAULT_MODULE = os.path.join(BUILD, "mod_tls_ja4_fault.so")
NAMES = ("JA4_STATUS", "JA4", "JA4_RAW", "JA4_RAW_OVERSIZE", "JA4_CIPHER")
PREFIXES = ("", "B_")
TMP = tempfile.mkdtemp(prefix="ja4test-")
KEY, CERT = os.path.join(TMP, "key.pem"), os.path.join(TMP, "cert.pem")


def setUpModule():
    if os.geteuid() == 0:
        raise unittest.SkipTest("must not run as root")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", KEY, "-out", CERT, "-subj", "/CN=a.test",
                    "-days", "2"], check=True, capture_output=True)


def tearDownModule():
    if os.environ.get("KEEP"):
        print("logs kept in", TMP)
    else:
        shutil.rmtree(TMP)


_ports = set()


def free_port():
    while True:
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        if port not in _ports:
            _ports.add(port)
            return port


def read(path):
    with open(path, errors="replace") as f:
        return f.read()


def have_module(name):
    return os.path.exists(os.path.join(MODDIR, "mod_%s.so" % name))


def load(name, optional=False):
    if re.search(r"\bmod_%s\.c" % name, STATIC) or \
            (optional and not have_module(name)):
        return ""
    return "LoadModule %s_module %s/mod_%s.so\n" % (name, MODDIR, name)


def log_format(mod_ssl):
    fields = ["status=%<s"] + ["cipher=%{SSL_CIPHER}x"] * mod_ssl
    for which in "<>":
        for p in PREFIXES:
            for n in NAMES:
                fields.append("%senv:%s%s=%%%s{%s%s}e" % (which, p, n, which, p, n))
                fields.append("%snote:%s%s=%%%s{%s%s}n" % (which, p, n, which, p, n))
    return "\\t".join(fields)


class Httpd:
    count = 0

    def __init__(self, conf, module=MODULE, first="", mod_ssl=True,
                 start=True):
        Httpd.count += 1
        self.dir = os.path.join(TMP, "httpd%d" % Httpd.count)
        os.makedirs(os.path.join(self.dir, "htdocs"))
        self.access = os.path.join(self.dir, "access.log")
        self.errors = os.path.join(self.dir, "error.log")
        self.conf = os.path.join(self.dir, "httpd.conf")
        mpm = "" if re.search(r"\b(event|worker|prefork)\.c", STATIC) \
            else load("mpm_event")
        with open(self.conf, "w") as f:
            f.write("ServerRoot %s\nDefaultRuntimeDir %s\nPidFile %s/pid\n"
                    "ServerName main.test\n" % ((self.dir,) * 3))
            f.write(mpm + first)
            for m in ("authz_core", "unixd", "log_config", "proxy",
                      "proxy_http", "http2"):
                f.write(load(m))
            f.write(load("socache_shmcb", optional=True))
            if mod_ssl:
                f.write(load("ssl"))
            if module and module not in first:
                f.write("LoadModule tls_ja4_module %s\n" % module)
            f.write("LoadModule ja4_test_module %s/mod_ja4_test.so\n" % BUILD)
            f.write("ErrorLog %s\nLogLevel warn tls_ja4:trace1\n" % self.errors)
            f.write('LogFormat "%s" ja4\nCustomLog %s ja4\n'
                    % (log_format(mod_ssl), self.access))
            f.write("DocumentRoot %s/htdocs\nStartServers 1\nServerLimit 2\n"
                    "ThreadsPerChild 25\nMaxRequestWorkers 50\n"
                    "ThreadLimit 25\n"
                    "<Location /dump>\nSetHandler ja4-dump\n</Location>\n"
                    "<Location /redir>\nSetHandler ja4-redirect\n</Location>\n"
                    % self.dir)
            if mod_ssl:
                f.write("SSLCertificateFile %s\nSSLCertificateKeyFile %s\n"
                        "SSLSessionCache none\n" % (CERT, KEY))
            f.write(conf)
        self.proc = None
        if start:
            self.start()

    def configtest(self):
        r = subprocess.run([HTTPD, "-t", "-f", self.conf],
                           capture_output=True, text=True, env=httpd_env())
        return r.returncode, r.stdout + r.stderr

    def start(self):
        out = open(os.path.join(self.dir, "stderr"), "w")
        self.proc = subprocess.Popen([HTTPD, "-DFOREGROUND", "-f", self.conf],
                                     stdout=out, stderr=out, env=httpd_env())
        out.close()
        for _ in range(100):
            if self.proc.poll() is not None:
                break
            if os.path.exists(os.path.join(self.dir, "pid")) \
                    and self.accepting():
                return
            time.sleep(0.1)
        raise RuntimeError("httpd did not start:\n" + self.error_text()
                           + read(os.path.join(self.dir, "stderr")))

    def accepting(self):
        port = re.search(r"Listen 127.0.0.1:(\d+)", read(self.conf)).group(1)
        try:
            socket.create_connection(("127.0.0.1", int(port)), 1).close()
            return True
        except OSError:
            return False

    def error_text(self):
        try:
            return read(self.errors)
        except FileNotFoundError:
            return ""

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            self.proc.wait(20)

    def log_size(self):
        try:
            return os.path.getsize(self.access)
        except FileNotFoundError:
            return 0

    def log_since(self, offset, n=1, timeout=5):
        """The n entries written after offset, as dicts without "-" values."""
        end = time.time() + timeout
        while True:
            lines = []
            if os.path.exists(self.access):
                with open(self.access) as f:
                    f.seek(offset)
                    # the last line may be incomplete
                    lines = f.read().split("\n")[:-1]
            if len(lines) >= n or time.time() > end:
                break
            time.sleep(0.05)
        entries = []
        for line in lines:
            pairs = (x.partition("=")[::2] for x in line.split("\t"))
            entries.append({k: v for k, v in pairs if v != "-"})
        return entries


class Relay:
    """Forwards connections to a port, records what the client sends, and can
    cut the first TLS record into records of the given payload size."""

    def __init__(self, port, split=0):
        self.dest, self.split = port, split
        self.conns = []
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                client, _ = self.sock.accept()
            except OSError:
                return
            server = socket.create_connection(("127.0.0.1", self.dest))
            sent = bytearray()
            self.conns.append(sent)
            threading.Thread(target=self._up, args=(client, server, sent),
                             daemon=True).start()
            threading.Thread(target=self._pump, args=(server, client, None),
                             daemon=True).start()

    def _up(self, client, server, sent):
        if self.split:
            head = client.recv(5, socket.MSG_WAITALL)
            body = client.recv(head[3] << 8 | head[4], socket.MSG_WAITALL)
            sent += head + body
            for i in range(0, len(body), self.split):
                part = body[i:i + self.split]
                server.sendall(head[:3] + len(part).to_bytes(2, "big") + part)
                time.sleep(0.002)
        self._pump(client, server, sent)

    @staticmethod
    def _pump(src, dst, record):
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                if record is not None:
                    record += data
                dst.sendall(data)
        except OSError:
            pass
        for s in (src, dst):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def hellos(self, conn=0):
        """Plaintext ClientHello messages of one connection."""
        data, msgs, out = bytes(self.conns[conn]), b"", []
        while len(data) >= 5:
            n = data[3] << 8 | data[4]
            if data[0] == 22:
                msgs += data[5:5 + n]
            elif data[0] == 23:
                break
            data = data[5 + n:]
        while len(msgs) >= 4 and msgs[0] == 1:
            n = int.from_bytes(msgs[1:4], "big")
            out.append(msgs[:4 + n])
            msgs = msgs[4 + n:]
        return out

    def close(self):
        self.sock.close()


def client_context(version=None, alpn=None):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    if version:
        ctx.minimum_version = ctx.maximum_version = version
    if alpn:
        ctx.set_alpn_protocols(alpn)
    return ctx


TLS12, TLS13 = ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3


def connect(port, sni="a.test", ctx=None, session=None):
    ctx = ctx or client_context()
    s = socket.create_connection(("127.0.0.1", port), 10)
    return ctx.wrap_socket(s, server_hostname=sni, session=session)


def talk(s, data):
    """Send raw bytes, return (status, body) of one response."""
    s.sendall(data.encode("latin-1") if isinstance(data, str) else data)
    r = http.client.HTTPResponse(s)
    r.begin()
    return r.status, r.read().decode()


def get(path="/dump", host="a.test", extra=""):
    return "GET %s HTTP/1.1\r\nHost: %s\r\n%s\r\n" % (path, host, extra)


def parse_dump(body):
    out = {}
    for line in body.splitlines():
        k, _, v = line.partition("=")
        out[k] = v
    return out


def only(d, kind="env:"):
    """The exported variables of one kind, without REDIRECT_ copies."""
    return {k[len(kind):]: v for k, v in d.items()
            if k.startswith(kind) and "REDIRECT_" not in k}


class Base(unittest.TestCase):
    maxDiff = None

    def relay(self, port, split=0):
        r = Relay(port, split)
        self.addCleanup(r.close)
        return r

    def conn(self, *a, **kw):
        s = connect(*a, **kw)
        self.addCleanup(s.close)
        return s

    def check(self, d, want, env="env:", note="note:"):
        self.assertEqual(only(d, env), want)
        self.assertEqual(only(d, note), want)

    @staticmethod
    def expect(relay, raw=True, prefix="", conn=0):
        fp, rawfp = ja4ref.ja4(relay.hellos(conn)[0])
        want = {prefix + "JA4_STATUS": "ok", prefix + "JA4": fp}
        if raw:
            want[prefix + "JA4_RAW"] = rawfp
        return want


class Main(Base):
    """Most cases share one instance."""

    @classmethod
    def setUpClass(cls):
        p = cls.p = {n: free_port() for n in
                     ("main", "http", "before", "after", "arg", "legacy",
                      "offdef", "errdoc", "proxy", "proxytls")}
        b = "JA4VarPrefix B_\nJA4ExportRaw Off\n"
        h2 = "Protocols h2 http/1.1\n"

        def vh(port, name, body="", tls=True):
            return ("<VirtualHost 127.0.0.1:%d>\nServerName %s\n%s%s\n"
                    "</VirtualHost>\n" % (p[port], name,
                                          "SSLEngine on\n" if tls else "", body))

        errdoc = "".join("ErrorDocument %d /dump\n" % c
                         for c in (400, 414, 417, 431))
        back = ("SSLProxyEngine on\nSSLProxyVerify none\n"
                "SSLProxyCheckPeerName off\nSSLProxyCheckPeerExpire off\n"
                "ProxyPass /back https://127.0.0.1:%d\n" % p["main"])
        conf = "".join("Listen 127.0.0.1:%d\n" % x for x in p.values())
        conf += "JA4Engine On\nJA4ExportRaw On\n"
        conf += vh("main", "a.test", h2 +
                   "<Location /reneg>\nSetHandler ja4-dump\n"
                   "SSLVerifyClient optional_no_ca\n</Location>")
        conf += vh("main", "b.test",
                   h2 + "ServerAlias alias.test *.b.test\n" + b)
        conf += vh("main", "off.test", h2 + "JA4Engine Off\n" + b)
        conf += vh("http", "a.test", tls=False)
        for mode in ("before", "after", "arg"):
            conf += vh(mode, "a.test", "JA4TestReplace " + mode)
        conf += vh("legacy", "a.test", "SSLProtocol TLSv1.2\n"
                   "SSLCipherSuite AES128-GCM-SHA256:@SECLEVEL=0\n"
                   "<Location /reneg>\nSetHandler ja4-dump\n"
                   "SSLVerifyClient optional_no_ca\n</Location>")
        conf += vh("offdef", "off.test", "JA4Engine Off")
        conf += vh("offdef", "b.test", b)
        conf += vh("errdoc", "a.test", errdoc)
        conf += vh("errdoc", "b.test", errdoc + b)
        conf += vh("errdoc", "off.test", errdoc + "JA4Engine Off\n")
        conf += vh("proxy", "a.test", back, tls=False)
        conf += vh("proxytls", "a.test", back)
        cls.httpd = Httpd(conf)

    @classmethod
    def tearDownClass(cls):
        cls.httpd.stop()

    def one(self, port="main", sni="a.test", host="a.test", path="/dump",
            split=0, ctx=None, extra=""):
        relay = self.relay(self.p[port], split)
        s = self.conn(relay.port, sni, ctx)
        status, body = talk(s, get(path, host, extra))
        self.assertEqual(status, 200)
        return relay, parse_dump(body), s

    def test_versions_sni_alpn(self):
        for version in (TLS12, TLS13):
            for sni in ("a.test", None):
                for alpn in (None, ["http/1.1"], ["x", "http/1.1"],
                             ["\u007f1", "http/1.1"]):
                    with self.subTest(version=version, sni=sni, alpn=alpn):
                        relay, d, _ = self.one(
                            sni=sni, ctx=client_context(version, alpn))
                        self.check(d, self.expect(relay))
                        self.assertEqual(
                            d["env:JA4"][:4],
                            "t%s%s" % ("12" if version == TLS12 else "13",
                                       "d" if sni else "i"))

    def test_split_records(self):
        for version in (TLS12, TLS13):
            for size in (1, 100):
                with self.subTest(version=version, size=size):
                    relay, d, _ = self.one(split=size,
                                           ctx=client_context(version))
                    self.check(d, self.expect(relay))

    def test_keepalive(self):
        relay, d, s = self.one()
        for _ in range(3):
            self.assertEqual(only(parse_dump(talk(s, get())[1])), only(d))
        self.assertEqual(len(relay.conns), 1)
        self.check(d, self.expect(relay))

    def test_resumption(self):
        for version in (TLS12, TLS13):
            with self.subTest(version=version):
                ctx = client_context(version)
                s = self.conn(self.p["main"], ctx=ctx)
                talk(s, get())
                relay = self.relay(self.p["main"])
                s2 = self.conn(relay.port, ctx=ctx, session=s.session)
                status, body = talk(s2, get())
                self.assertTrue(s2.session_reused)
                self.check(parse_dump(body), self.expect(relay))

    def test_resumption_keeps_sni_vhost(self):
        for version in (TLS12, TLS13):
            with self.subTest(version=version):
                ctx = client_context(version)
                s = self.conn(self.p["main"], "b.test", ctx)
                talk(s, get(host="b.test"))
                s2 = self.conn(self.p["main"], "b.test", ctx, s.session)
                off = self.httpd.log_size()
                self.assertEqual(talk(s2, "BAD\r\n\r\n")[0], 400)
                self.assertTrue(s2.session_reused)
                e, = self.httpd.log_since(off)
                self.assertEqual(set(only(e, "<env:")), {"B_JA4_STATUS", "B_JA4"})

    def test_renegotiation_keeps_first(self):
        relay = self.relay(self.p["main"])
        s = self.conn(relay.port, ctx=client_context(TLS12))
        want = None
        for path in ("/dump", "/reneg", "/dump"):
            status, body = talk(s, get(path))
            self.assertEqual(status, 200)
            want = want or self.expect(relay)
            self.check(parse_dump(body), want)
        # 22 after application data: a second handshake did take place
        data, types = bytes(relay.conns[0]), []
        while len(data) >= 5:
            types.append(data[0])
            data = data[5 + (data[3] << 8 | data[4]):]
        self.assertIn(22, types[types.index(23):])

    def test_http2_parallel_streams(self):
        curl = shutil.which("curl")
        if not curl or "HTTP2" not in subprocess.run(
                [curl, "-V"], capture_output=True, text=True).stdout:
            self.skipTest("no curl with HTTP/2")
        relay = self.relay(self.p["main"])
        url = "https://a.test:%d/dump?sleep" % relay.port
        out = [os.path.join(TMP, "h2-%d" % i) for i in range(3)]
        r = subprocess.run(
            [curl, "-sk", "--http2", "--parallel", "--resolve",
             "a.test:%d:127.0.0.1" % relay.port, "-w", "%{http_version} "]
            + [x for o in out for x in ("-o", o, url)],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(r.stdout.split(), ["2"] * 3)
        self.assertEqual(len(relay.conns), 1)
        dumps = [parse_dump(read(o)) for o in out]
        want = self.expect(relay)
        self.assertIn("h2_", want["JA4"])
        for d in dumps:
            self.check(d, want)
        times = sorted((int(d["start"]), int(d["end"])) for d in dumps)
        self.assertTrue(any(b[0] < a[1] for a, b in zip(times, times[1:])),
                        "streams did not overlap")

    def test_callback_replaced(self):
        relay, d, _ = self.one("before")
        self.check(d, {"JA4_STATUS": "missing"})
        for port in ("after", "arg"):
            with self.subTest(port):
                relay, d, _ = self.one(port)
                self.check(d, self.expect(relay))

    def test_rejected_hello(self):
        off = self.httpd.log_size()
        err = len(self.httpd.error_text())
        s = socket.create_connection(("127.0.0.1", self.p["main"]), 10)
        self.addCleanup(s.close)
        n = 131396 + 1
        s.sendall(b"\x16\3\1\x40\0" + b"\1" + n.to_bytes(3, "big")
                  + b"\3\3" + bytes(0x4000 - 6))
        s.settimeout(10)
        self.assertEqual(s.recv(1), b"\x15")        # alert
        relay, d, _ = self.one()                    # still serving
        self.check(d, self.expect(relay))
        self.assertEqual(len(self.httpd.log_since(off)), 1)
        log = self.httpd.error_text()[err:]
        self.assertEqual(log.count("JA4: t"), 1)

    def test_backend_connection(self):
        off = self.httpd.log_size()
        s = socket.create_connection(("127.0.0.1", self.p["proxy"]), 10)
        self.addCleanup(s.close)
        status, body = talk(s, get("/back/dump"))
        self.assertEqual(status, 200)
        entries = self.httpd.log_since(off, 2)
        front = [e for e in entries if not only(e, "<env:")]
        self.assertEqual(len(front), 1)             # front: nothing
        self.assertEqual(only(front[0], "<note:"), {})

        off = self.httpd.log_size()
        relay = self.relay(self.p["proxytls"])
        s = self.conn(relay.port, ctx=client_context(TLS12, ["http/1.1"]))
        status, body = talk(s, get("/back/dump"))
        self.assertEqual(status, 200)
        want = self.expect(relay)
        self.assertNotEqual(parse_dump(body)["env:JA4"], want["JA4"])
        entries = [only(e, "<env:") for e in self.httpd.log_since(off, 2)]
        self.assertEqual(entries.count(want), 1)    # front: its own client

    def raw_client(self, mode, path="/dump"):
        r = subprocess.run([os.path.join(BUILD, "tls12_client"),
                            str(self.p["legacy"]), mode, path],
                           capture_output=True, text=True, timeout=20)
        self.assertEqual(r.returncode, 0, r.stderr)
        head, _, rest = r.stdout.partition("\n\n" if mode != "v2" else "\n")
        self.assertIn(" 200 ", rest.splitlines()[0])
        return bytes.fromhex(head[6:]), parse_dump(rest.replace("\r", ""))

    def test_repeated_unknown_extension(self):
        hello, d = self.raw_client("repeat")
        fp, raw = ja4ref.ja4(hello)
        self.check(d, {"JA4_STATUS": "ok", "JA4": fp, "JA4_RAW": raw})
        self.assertEqual(raw, "t12i020400_009c,00ff_000d,9999,9999,9999"
                              "_0401,0804")

    def test_no_extensions(self):
        hello, d = self.raw_client("noext")
        fp, raw = ja4ref.ja4(hello)
        self.assertTrue(fp.endswith("_000000000000"))
        self.check(d, {"JA4_STATUS": "ok", "JA4": fp, "JA4_RAW": raw})

    def test_sslv2_hello(self):
        if int(OPENSSL.split(".")[0]) >= 4:
            self.skipTest("OpenSSL 4 does not accept SSLv2-format hellos")
        _, d = self.raw_client("v2")
        self.check(d, {"JA4_STATUS": "missing"})
        # the hello of a renegotiation does not take its place, not even
        # for the next request
        off = self.httpd.log_size()
        _, d = self.raw_client("v2", "/reneg")
        self.assertEqual([only(e, "<env:") for e in
                          self.httpd.log_since(off, 2)],
                         [{"JA4_STATUS": "missing"}] * 2)
        self.assertEqual(d["renegotiated"], "1")
        self.check(d, {"JA4_STATUS": "missing"})

    def test_vhost_settings(self):
        for sni, host in (("a.test", "a.test"), ("b.test", "b.test"),
                          ("x.b.test", "x.b.test"), ("a.test", "b.test"),
                          ("b.test", "a.test"), (None, "b.test"),
                          ("off.test", "b.test"), ("b.test", "off.test"),
                          ("a.test", "off.test"),
                          # in no vhost: httpd takes the default one, a.test
                          ("a.test", "nosuch.test"),
                          ("b.test", "nosuch.test"),
                          ("off.test", "nosuch.test"),
                          ("nosuch.test", "nosuch.test"),
                          ("nosuch.test", "b.test")):
            with self.subTest(sni=sni, host=host):
                off = self.httpd.log_size()
                relay, d, _ = self.one(sni=sni, host=host)
                if host == "off.test":
                    want = {}
                elif host in ("a.test", "nosuch.test"):
                    want = self.expect(relay)
                else:
                    want = self.expect(relay, raw=False, prefix="B_")
                self.check(d, want)
                self.assertFalse([k for k in d if "REDIRECT_" in k])
                e, = self.httpd.log_since(off)
                self.check(e, want, "<env:", "<note:")

    def test_engine_off_in_default_vhost(self):
        relay, d, _ = self.one("offdef", None, "b.test")
        self.check(d, self.expect(relay, raw=False, prefix="B_"))
        relay, d, _ = self.one("offdef", "b.test", "off.test")
        self.check(d, {})

    def test_internal_redirects(self):
        relay, d, _ = self.one(path="/redir?2")
        want = self.expect(relay)
        self.check(d, want)
        self.assertEqual(d["env:REDIRECT_JA4"], want["JA4"])
        self.assertEqual(d["env:REDIRECT_REDIRECT_JA4"], want["JA4"])
        relay, d, _ = self.one(sni="a.test", host="b.test", path="/redir?2")
        self.check(d, self.expect(relay, raw=False, prefix="B_"))
        self.assertFalse([k for k in d if k.endswith("REDIRECT_JA4")])

    # (request, status, does httpd get as far as choosing a vhost)
    REFUSED = {
        "bad request line": ("BAD\r\n\r\n", 400, False),
        "long request line": ("GET /%s HTTP/1.1\r\nHost: a.test\r\n\r\n"
                              % ("x" * 9000), 414, False),
        "oversized header": (get(extra="X: %s\r\n" % ("x" * 9000)), 400, False),
        "malformed header": (get(extra="no colon\r\n"), 400, False),
        "absolute URI, malformed header":
            (get("https://off.test/dump", extra="no colon\r\n"), 400, False),
        "missing Host": ("GET /dump HTTP/1.1\r\n\r\n", 400, True),
        "blank Host": (get(host=""), 400, True),
        "HTTP/1.0 without Host, bad Expect":
            ("GET /dump HTTP/1.0\r\nExpect: x\r\n\r\n", 417, True),
        "unknown Host, bad Expect":
            (get(host="nosuch.test", extra="Expect: x\r\n"), 417, True),
        "empty host in URI, bad Expect":
            (get("https:///dump", extra="Expect: x\r\n"), 417, True),
        "only a port in URI, bad Expect":
            (get("https://:443/dump", extra="Expect: x\r\n"), 417, True),
        "empty host in URI, malformed header":
            (get("https:///dump", extra="no colon\r\n"), 400, False),
        "no Host before malformed header":
            ("GET /dump HTTP/1.1\r\nno colon\r\n\r\n", 400, False),
        "malformed Host": (get(host="a b"), 400, False),
        "bad Expect": (get(extra="Expect: x\r\n"), 417, True),
        "bad Expect, absolute URI":
            (get("https://a.test/dump", extra="Expect: x\r\n"), 417, True),
    }

    def refused(self, port, sni, data, status):
        off = self.httpd.log_size()
        relay = self.relay(self.p[port])
        s = self.conn(relay.port, sni)
        got, body = talk(s, data)
        self.assertEqual(got, status)
        e, = self.httpd.log_since(off)
        self.assertEqual(e["status"], str(status))
        return relay, parse_dump(body), e

    def test_refused(self):
        for name, (data, status, _) in self.REFUSED.items():
            with self.subTest(name):
                relay, _, e = self.refused("main", "a.test", data, status)
                self.check(e, self.expect(relay), "<env:", "<note:")

    def test_refused_errordocument(self):
        for name, (data, status, _) in self.REFUSED.items():
            with self.subTest(name):
                relay, d, e = self.refused("errdoc", "a.test", data, status)
                want = self.expect(relay)
                self.check(e, want, "<env:", "<note:")      # original
                self.check(e, want, ">env:", ">note:")      # redirected
                self.check(d, want)

    def test_refused_sni_vhost_settings(self):
        """SNI says b.test or off.test; the request names a.test, if any."""
        for sni in ("b.test", "off.test"):
            for port in ("main", "errdoc"):
                for name, (data, status, chosen) in self.REFUSED.items():
                    with self.subTest(name, port=port, sni=sni):
                        relay, d, e = self.refused(port, sni, data, status)
                        if chosen:
                            want = self.expect(relay)
                        elif sni == "off.test":
                            want = {}
                        else:
                            want = self.expect(relay, raw=False, prefix="B_")
                        self.check(e, want, "<env:", "<note:")
                        self.check(e, want, ">env:", ">note:")
                        if port == "errdoc":
                            self.check(d, want)
                            self.assertEqual(
                                {k[13:]: v for k, v in d.items()
                                 if k.startswith("env:REDIRECT_")}, want)

    def test_refused_sni_alias(self):
        for sni in ("alias.test", "x.b.test"):
            with self.subTest(sni):
                relay, _, e = self.refused("main", sni, "BAD\r\n\r\n", 400)
                self.check(e, self.expect(relay, raw=False, prefix="B_"),
                           "<env:", "<note:")

    def test_http2_refused(self):
        curl = shutil.which("curl")
        if not curl or "HTTP2" not in subprocess.run(
                [curl, "-V"], capture_output=True, text=True).stdout:
            self.skipTest("no curl with HTTP/2")
        big = "X-Big: " + "x" * 9000
        # (SNI, Host, header, status, prefix of the variables or None)
        for sni, host, header, status, prefix in (
                ("a.test", "a.test", "Expect: x", 417, ""),
                ("a.test", "b.test", "Expect: x", 417, "B_"),
                ("a.test", "off.test", "Expect: x", 417, None),
                # a host in no vhost: httpd takes a.test
                ("b.test", "nosuch.test", "Expect: x", 417, ""),
                ("off.test", "nosuch.test", "Expect: x", 417, ""),
                # refused before the vhost is chosen: that of the SNI
                ("a.test", "a.test", big, 431, ""),
                ("b.test", "a.test", big, 431, "B_"),
                ("off.test", "a.test", big, 431, None)):
            with self.subTest(sni=sni, host=host, status=status):
                relay = self.relay(self.p["main"])
                off = self.httpd.log_size()
                r = subprocess.run(
                    [curl, "-sk", "--http2", "--resolve",
                     "%s:%d:127.0.0.1" % (sni, relay.port),
                     "-H", "Host: " + host, "-H", header, "-o", os.devnull,
                     "-w", "%{http_version} %{http_code}",
                     "https://%s:%d/dump" % (sni, relay.port)],
                    capture_output=True, text=True, timeout=20)
                self.assertEqual(r.stdout, "2 %d" % status)
                want = {} if prefix is None else self.expect(
                    relay, raw=prefix == "", prefix=prefix)
                e, = self.httpd.log_since(off)
                self.check(e, want, "<env:", "<note:")

    def test_refused_after_vhost_change(self):
        for port in ("main", "errdoc"):
            for sni, host, prefix in (("a.test", "b.test", "B_"),
                                      ("a.test", "off.test", None),
                                      ("off.test", "b.test", "B_")):
                with self.subTest(port=port, sni=sni, host=host):
                    relay, d, e = self.refused(
                        port, sni, get(host=host, extra="Expect: x\r\n"), 417)
                    want = {} if prefix is None else \
                        self.expect(relay, raw=False, prefix=prefix)
                    self.check(e, want, "<env:", "<note:")
                    self.check(e, want, ">env:", ">note:")
                    if port == "errdoc":
                        self.assertEqual(
                            {k[13:]: v for k, v in d.items()
                             if k.startswith("env:REDIRECT_")}, want)

    def test_plain_http_and_request_header(self):
        headers = "".join("%s: forged\r\n" % n for n in NAMES)
        s = socket.create_connection(("127.0.0.1", self.p["http"]), 10)
        self.addCleanup(s.close)
        off = self.httpd.log_size()
        status, body = talk(s, get(extra=headers))
        self.assertEqual(status, 200)
        self.check(parse_dump(body), {})
        e, = self.httpd.log_since(off)
        self.check(e, {}, "<env:", "<note:")
        relay, d, _ = self.one(extra=headers)
        self.check(d, self.expect(relay))
        relay, d, _ = self.one("before", extra=headers)
        self.check(d, {"JA4_STATUS": "missing"})

    def test_plain_http_on_tls_port(self):
        off = self.httpd.log_size()
        s = socket.create_connection(("127.0.0.1", self.p["main"]), 10)
        self.addCleanup(s.close)
        self.assertEqual(talk(s, get())[0], 400)
        e, = self.httpd.log_since(off)
        self.check(e, {}, "<env:", "<note:")


class Single(Base):
    """Cases that need an instance of their own."""

    def start(self, globals_="", vhost="", **kw):
        port = free_port()
        httpd = Httpd("Listen 127.0.0.1:%d\nJA4Engine On\nJA4ExportRaw On\n%s\n"
                      "<VirtualHost 127.0.0.1:%d>\nServerName a.test\n"
                      "SSLEngine on\n%s\n</VirtualHost>\n"
                      % (port, globals_, port, vhost), **kw)
        self.addCleanup(httpd.stop)
        return httpd, port

    def fetch(self, port, ctx=None):
        relay = self.relay(port)
        status, body = talk(self.conn(relay.port, ctx=ctx), get())
        return relay, status, parse_dump(body)

    def test_hello_size_limit(self):
        _, port = self.start("JA4MaxHelloSize 1024")
        ctx = client_context(alpn=["p%03d" % i * 10 for i in range(40)]
                             + ["http/1.1"])
        relay, _, d = self.fetch(port, ctx)
        self.assertGreater(len(relay.hellos()[0]), 1024)
        self.check(d, {"JA4_STATUS": "oversize"})
        # the limit includes the four-byte header
        size = len(relay.hellos()[0])
        for limit, status in ((size - 1, "oversize"), (size, "ok")):
            _, port = self.start("JA4MaxHelloSize %d" % limit)
            relay, _, d = self.fetch(port, ctx)
            self.assertEqual(len(relay.hellos()[0]), size)
            self.assertEqual(d["env:JA4_STATUS"], status)

    def test_raw_size_limit(self):
        _, port = self.start("JA4MaxRawSize 128")
        relay, _, d = self.fetch(port)
        want = self.expect(relay, raw=False)
        want["JA4_RAW_OVERSIZE"] = "1"
        self.check(d, want)
        size = len(ja4ref.ja4(relay.hellos()[0])[1])
        _, port = self.start("JA4MaxRawSize %d" % size)
        relay, _, d = self.fetch(port)
        self.check(d, self.expect(relay))

    def test_strict_host_check(self):
        """httpd itself refuses a Host that matches no vhost"""
        port = free_port()
        httpd = Httpd("Listen 127.0.0.1:%d\nJA4Engine On\nStrictHostCheck On\n"
                      % port + "".join(
                          "<VirtualHost 127.0.0.1:%d>\nServerName %s\n"
                          "SSLEngine on\n%s\n</VirtualHost>\n" % (port, n, b)
                          for n, b in (("a.test", ""),
                                       ("off.test", "JA4Engine Off"))))
        self.addCleanup(httpd.stop)
        for sni in ("a.test", "off.test"):
            with self.subTest(sni):
                relay = self.relay(port)
                s = self.conn(relay.port, sni)
                off = httpd.log_size()
                self.assertEqual(talk(s, get(host="nosuch.test"))[0], 400)
                e, = httpd.log_since(off)
                self.check(e, self.expect(relay, raw=False), "<env:", "<note:")

    def test_vhost_drops_inherited_prefix(self):
        _, port = self.start("JA4VarPrefix P_", 'JA4VarPrefix ""')
        relay, _, d = self.fetch(port)
        self.check(d, self.expect(relay))
        _, port = self.start("JA4VarPrefix P_")
        relay, _, d = self.fetch(port)
        self.check(d, self.expect(relay, prefix="P_"))

    def fault(self, what):
        os.environ["JA4_FAULT"] = what
        try:
            return self.start(module=FAULT_MODULE)
        finally:
            del os.environ["JA4_FAULT"]

    def test_attach_failure(self):
        """no ex_data index, or it cannot be set"""
        for what, message in (("index", "no OpenSSL ex_data index"),
                              ("exdata", "cannot attach")):
            with self.subTest(what):
                httpd, port = self.fault(what)
                _, status, d = self.fetch(port)
                self.assertEqual(status, 200)
                self.check(d, {"JA4_STATUS": "missing"})
                self.assertIn(message, httpd.error_text())

    def test_error_status(self):
        httpd, port = self.fault("digest")
        _, status, d = self.fetch(port)
        self.assertEqual(status, 200)               # handshake not affected
        self.check(d, {"JA4_STATUS": "error"})
        self.assertIn("no fingerprint: SHA-256 failed", httpd.error_text())

    def test_hello_retry_request(self):
        """The first hello counts, whatever the second one is like."""
        def ask(port):
            relay = self.relay(port)
            r = subprocess.run(
                ["openssl", "s_client", "-connect", "127.0.0.1:%d" % relay.port,
                 "-servername", "a.test", "-tls1_3", "-groups",
                 "P-521:X25519", "-quiet", "-alpn",
                 ",".join("pad%05d" % i for i in range(60)) + ",http/1.1"],
                input=get(extra="Connection: close\r\n"), text=True,
                capture_output=True, timeout=20)
            hellos = relay.hellos()
            self.assertEqual(len(hellos), 2, r.stderr)
            return relay, hellos, parse_dump(r.stdout.replace("\r", ""))

        vhost = "SSLOpenSSLConfCmd Curves X25519"
        _, port = self.start(vhost=vhost)
        relay, hellos, d = ask(port)
        self.check(d, self.expect(relay))
        first, second = map(len, hellos)
        self.assertGreater(first, second)
        _, port = self.start("JA4MaxHelloSize %d" % second, vhost=vhost)
        relay, hellos, d = ask(port)
        self.check(d, {"JA4_STATUS": "oversize"})

    def test_no_engine_no_capture(self):
        httpd, port = self.start(vhost="JA4Engine Off")
        conf = read(httpd.conf).replace("JA4Engine On\n", "")
        httpd.stop()
        with open(httpd.conf, "w") as f:
            f.write(conf)
        os.unlink(httpd.errors)
        httpd.start()
        _, status, d = self.fetch(port)
        self.assertEqual(status, 200)
        self.check(d, {})
        self.assertNotIn("JA4", httpd.error_text())

    def test_graceful_restart(self):
        httpd, port = self.start()
        for _ in range(3):
            subprocess.run([HTTPD, "-f", httpd.conf, "-k", "graceful"],
                           check=True, capture_output=True, env=httpd_env())
            time.sleep(0.7)
            relay, status, d = self.fetch(port)
            self.assertEqual(status, 200)
            self.check(d, self.expect(relay))
        self.assertNotRegex(httpd.error_text(), "exit signal|Segmentation")

    def test_invalid_config(self):
        bad = ["JA4Engine maybe", "JA4ExportRaw 1", "JA4ExportCipher 1",
               "JA4VarPrefix a-b",
               "JA4VarPrefix " + "x" * 33, "JA4VarPrefix",
               "JA4VarPrefix a b", "JA4VarPrefix HTTP_",
               "JA4VarPrefix http_x", "JA4MaxHelloSize 0",
               "JA4MaxHelloSize 511", "JA4MaxHelloSize 131073",
               "JA4MaxHelloSize 99999999999999999999", "JA4MaxHelloSize 1k",
               "JA4MaxHelloSize -600", "JA4MaxHelloSize +600",
               'JA4MaxHelloSize ""', "JA4MaxRawSize 127", "JA4MaxRawSize 65537",
               "JA4MaxRawSize 0"]
        bad += ["<VirtualHost *:1>\n%s 600\n</VirtualHost>" % n
                for n in ("JA4MaxHelloSize", "JA4MaxRawSize")]
        good = ["JA4VarPrefix " + "x" * 32, "JA4VarPrefix HTTPS_", 'JA4VarPrefix ""',
                "JA4MaxHelloSize 512", "JA4MaxHelloSize 131072",
                "JA4MaxRawSize 128", "JA4MaxRawSize 65536"]
        for line in bad + good:
            with self.subTest(line):
                rc, out = Httpd("Listen 127.0.0.1:1\n" + line + "\n",
                                start=False).configtest()
                if line in good:
                    self.assertEqual(rc, 0, out)
                else:
                    self.assertNotEqual(rc, 0)
                    self.assertIn(re.search(r"JA4\w+", line).group(), out)

    def test_mod_ssl_missing(self):
        # the test module does not need mod_ssl either
        h = Httpd("Listen 127.0.0.1:%d\nJA4Engine On\n" % free_port(),
                  mod_ssl=False, start=False)
        rc, out = h.configtest()
        self.assertNotEqual(rc, 0)
        self.assertIn("mod_ssl is not loaded", out)
        with self.assertRaises(RuntimeError):
            h.start()
        rc, out = Httpd("Listen 127.0.0.1:1\nJA4Engine Off\n", mod_ssl=False,
                        start=False).configtest()
        self.assertEqual(rc, 0, out)

    def test_modsecurity_phase1(self):
        if not have_module("security2"):
            self.skipTest("ModSecurity v2 is not installed")
        ours = "LoadModule tls_ja4_module %s\n" % MODULE
        theirs = load("unique_id") + load("security2")
        rules = ("SecRuleEngine On\nSecAuditEngine Off\nSecDataDir %s\n"
                 "SecTmpDir %s\n"
                 'SecRule ENV:JA4_STATUS "!@streq ok" '
                 '"id:1,phase:1,deny,status:406"\n'
                 'SecRule ENV:JA4 "@beginsWith t12" '
                 '"id:2,phase:1,deny,status:403"\n' % (TMP, TMP))
        for order in (ours + theirs, theirs + ours):
            with self.subTest(first=order.split()[1]):
                _, port = self.start(rules, first=order)
                self.assertEqual(self.fetch(port, client_context(TLS12))[1], 403)
                relay, status, d = self.fetch(port, client_context(TLS13))
                self.assertEqual(status, 200)
                self.check(d, self.expect(relay))
                _, port = self.start(rules, "JA4TestReplace before",
                                     first=order)
                self.assertEqual(self.fetch(port)[1], 406)

    def test_modsecurity_phase1_request_vhost(self):
        """Phase 1 sees the variables of the request's vhost, not of the SNI
        vhost. This depends on the order within post_read_request."""
        if not have_module("security2"):
            self.skipTest("ModSecurity v2 is not installed")
        ours = "LoadModule tls_ja4_module %s\n" % MODULE
        theirs = load("unique_id") + load("security2")
        for order in (ours + theirs, theirs + ours):
            with self.subTest(first=order.split()[1]):
                port = free_port()
                vh = ("<VirtualHost 127.0.0.1:%d>\nServerName %%s\n"
                      "SSLEngine on\n%%s\n</VirtualHost>\n" % port)
                httpd = Httpd(
                    "Listen 127.0.0.1:%d\nJA4Engine On\n"
                    "SecRuleEngine On\nSecAuditEngine Off\nSecDataDir %s\n"
                    "SecTmpDir %s\n"
                    'SecRule ENV:JA4_STATUS "@streq ok" '
                    '"id:1,phase:1,deny,status:406"\n'
                    'SecRule ENV:B_JA4_STATUS "@streq ok" '
                    '"id:2,phase:1,deny,status:403"\n' % (port, TMP, TMP)
                    + vh % ("a.test", "")
                    + vh % ("b.test", "JA4VarPrefix B_"), first=order)
                self.addCleanup(httpd.stop)
                for sni, host, status in (("a.test", "b.test", 403),
                                          ("b.test", "a.test", 406)):
                    s = self.conn(port, sni)
                    self.assertEqual(talk(s, get(host=host))[0], status)


class Cipher(Base):
    """JA4ExportCipher. The other classes do not set it, and check all
    variables, so they cover the default."""

    OLD, NEW = "ECDHE-RSA-AES256-GCM-SHA384", "ECDHE-RSA-AES128-GCM-SHA256"

    @classmethod
    def setUpClass(cls):
        p = cls.p = {n: free_port() for n in
                     ("main", "errdoc", "http", "before", "forget", "gone")}
        errdoc = "".join("ErrorDocument %d /dump\n" % c for c in (400, 403, 417))
        tls = ("SSLEngine on\nProtocols h2 http/1.1\n"
               "H2Upgrade on\n"
               "SSLCipherSuite %s:%s\nSSLHonorCipherOrder on\n"
               % (cls.OLD, cls.NEW))

        def vh(port, name, body):
            return ("<VirtualHost 127.0.0.1:%d>\nServerName %s\n%s\n"
                    "</VirtualHost>\n" % (p[port], name, body))

        conf = "".join("Listen 127.0.0.1:%d\n" % x for x in p.values())
        conf += "JA4Engine On\nJA4ExportCipher On\n"
        for port, body in (("main", tls), ("errdoc", tls + errdoc)):
            conf += vh(port, "a.test", body + "".join(
                "<Location %s>\nSetHandler %s\nSSLCipherSuite %s\n"
                "</Location>\n" % (path, handler, cls.NEW)
                for path, handler in (("/reneg", "ja4-dump"),
                                      ("/reneg-redir", "ja4-redirect"),
                                      ("/reneg-denied", "ja4-dump")))
                + "<Location /reneg-denied>\nRequire all denied\n</Location>\n")
            conf += vh(port, "b.test", body + "JA4VarPrefix B_")
            conf += vh(port, "nocipher.test", body + "JA4ExportCipher Off")
            conf += vh(port, "off.test", body + "JA4Engine Off")
        conf += vh("http", "a.test", "")
        for mode in ("before", "forget", "gone"):
            conf += vh(mode, "a.test", tls + "JA4TestReplace " + mode)
        cls.httpd = Httpd(conf)

    @classmethod
    def tearDownClass(cls):
        cls.httpd.stop()

    def one(self, port="main", sni="a.test", data=None, ctx=None, status=200):
        """Returns the relay, the dump, the log entry, the client's cipher."""
        relay = self.relay(self.p[port])
        s = self.conn(relay.port, sni, ctx)
        off = self.httpd.log_size()
        got, body = talk(s, data or get())
        self.assertEqual(got, status)
        e, = self.httpd.log_since(off)
        self.assertEqual(e["cipher"], s.cipher()[0])
        return relay, parse_dump(body), e, s.cipher()[0]

    def want(self, relay, cipher, prefix=""):
        return dict(self.expect(relay, raw=False, prefix=prefix),
                    **{prefix + "JA4_CIPHER": cipher})

    def test_versions(self):
        for version in (TLS12, TLS13):
            with self.subTest(version=version):
                relay, d, e, cipher = self.one(ctx=client_context(version))
                if version == TLS12:
                    self.assertEqual(cipher, self.OLD)
                self.check(d, self.want(relay, cipher))
                self.check(e, self.want(relay, cipher), "<env:", "<note:")

    def test_http2(self):
        """The test module returns another value to lookups from the threads
        of HTTP/2 streams, so this also checks that there are none."""
        curl = shutil.which("curl")
        if not curl or "HTTP2" not in subprocess.run(
                [curl, "-V"], capture_output=True, text=True).stdout:
            self.skipTest("no curl with HTTP/2")
        for version in ("1.2", "1.3"):
            with self.subTest(version=version):
                relay = self.relay(self.p["main"])
                off = self.httpd.log_size()
                out = [os.path.join(TMP, "h2c-%s-%d" % (version, i))
                       for i in range(3)]
                r = subprocess.run(
                    [curl, "-sk", "--http2", "--parallel", "--tls-max",
                     version, "--resolve",
                     "a.test:%d:127.0.0.1" % relay.port,
                     "-w", "%{http_version} "]
                    + [x for o in out for x in
                       ("-o", o, "https://a.test:%d/dump?sleep" % relay.port)],
                    capture_output=True, text=True, timeout=30)
                self.assertEqual(r.stdout.split(), ["2"] * 3)
                self.assertEqual(len(relay.conns), 1)
                entries = self.httpd.log_since(off, 3)
                cipher = entries[0]["cipher"]
                self.assertEqual(cipher.startswith("TLS_"), version == "1.3")
                for o in out:
                    self.check(parse_dump(read(o)), self.want(relay, cipher))
                for e in entries:
                    self.check(e, self.want(relay, cipher), "<env:", "<note:")

    def test_vhosts(self):
        for sni in ("a.test", "b.test"):
            for host in ("a.test", "b.test", "nocipher.test", "off.test"):
                with self.subTest(sni=sni, host=host):
                    relay, d, _, cipher = self.one(sni=sni, data=get(host=host))
                    want = self.want(relay, cipher,
                                     "B_" if host == "b.test" else "")
                    if host == "nocipher.test":
                        want = self.expect(relay, raw=False)
                    elif host == "off.test":
                        want = {}
                    self.check(d, want)

    def test_enabled_in_one_vhost(self):
        port = free_port()
        vh = ("<VirtualHost 127.0.0.1:%d>\nServerName %%s\nSSLEngine on\n%%s\n"
              "</VirtualHost>\n" % port)
        httpd = Httpd("Listen 127.0.0.1:%d\nProtocols h2 http/1.1\n"
                      "JA4Engine On\n" % port
                      + vh % ("a.test", "")
                      + vh % ("b.test", "JA4ExportCipher On"))
        self.addCleanup(httpd.stop)
        off = httpd.log_size()
        s = self.conn(port)
        self.assertNotIn("env:JA4_CIPHER", parse_dump(talk(s, get())[1]))
        d = parse_dump(talk(s, get(host="b.test"))[1])
        self.assertEqual(d["env:JA4_CIPHER"], s.cipher()[0])
        curl = shutil.which("curl")
        if not curl or "HTTP2" not in subprocess.run(
                [curl, "-V"], capture_output=True, text=True).stdout:
            self.skipTest("no curl with HTTP/2")
        self.assertEqual(len(httpd.log_since(off, 2)), 2)
        off = httpd.log_size()
        r = subprocess.run([curl, "-sk", "--http2", "--resolve",
                            "b.test:%d:127.0.0.1" % port,
                            "-w", "version=%{http_version}",
                            "https://b.test:%d/dump" % port],
                           capture_output=True, text=True, timeout=20)
        self.assertEqual(parse_dump(r.stdout)["version"], "2")
        e, = httpd.log_since(off)
        self.assertEqual(parse_dump(r.stdout)["env:JA4_CIPHER"], e["cipher"])

    def test_refused(self):
        bad, expect = "BAD\r\n\r\n", "Expect: x\r\n"
        for port in ("main", "errdoc"):
            for sni, data, status, prefix in (
                    ("a.test", bad, 400, ""),
                    ("b.test", bad, 400, "B_"),
                    ("a.test", get(extra=expect), 417, ""),
                    ("a.test", get(host="b.test", extra=expect), 417, "B_"),
                    ("off.test", get(host="b.test", extra=expect), 417, "B_"),
                    ("b.test", get(host="off.test", extra=expect), 417, None)):
                with self.subTest(port=port, sni=sni, data=data):
                    relay, d, e, cipher = self.one(port, sni, data,
                                                   status=status)
                    want = {} if prefix is None else \
                        self.want(relay, cipher, prefix)
                    self.check(e, want, "<env:", "<note:")
                    self.check(e, want, ">env:", ">note:")
                    if port == "errdoc":
                        self.check(d, want)
                        self.assertEqual({k[13:]: v for k, v in d.items()
                                          if k.startswith("env:REDIRECT_")},
                                         want)

    def test_without_fingerprint(self):
        for port in ("before", "forget"):
            with self.subTest(port):
                _, d, _, cipher = self.one(port)
                self.check(d, {"JA4_STATUS": "missing", "JA4_CIPHER": cipher})
        port = free_port()
        httpd = Httpd("Listen 127.0.0.1:%d\nJA4Engine On\nJA4ExportCipher On\n"
                      "JA4MaxHelloSize 512\nSSLEngine on\n" % port)
        self.addCleanup(httpd.stop)
        s = self.conn(port, ctx=client_context(
            alpn=["p%03d" % i * 10 for i in range(40)] + ["http/1.1"]))
        self.check(parse_dump(talk(s, get())[1]),
                   {"JA4_STATUS": "oversize", "JA4_CIPHER": s.cipher()[0]})

    def test_http2_without_connection_state(self):
        """A stream must not ask mod_ssl, so it has no cipher."""
        curl = shutil.which("curl")
        if not curl or "HTTP2" not in subprocess.run(
                [curl, "-V"], capture_output=True, text=True).stdout:
            self.skipTest("no curl with HTTP/2")
        r = subprocess.run([curl, "-sk", "--http2", "-w",
                            "version=%{http_version}",
                            "https://127.0.0.1:%d/dump" % self.p["forget"]],
                           capture_output=True, text=True, timeout=20)
        d = parse_dump(r.stdout)
        self.assertEqual(d["version"], "2")
        self.check(d, {"JA4_STATUS": "missing"})

    def test_lookup_fails_later(self):
        """mod_ssl has freed its SSL object already: the copy remains"""
        relay, d, _, cipher = self.one("gone")
        self.check(d, self.want(relay, cipher))

    def test_plain_http(self):
        off = self.httpd.log_size()
        for port, status in (("http", 200), ("main", 400)):
            s = socket.create_connection(("127.0.0.1", self.p[port]), 10)
            self.addCleanup(s.close)
            self.assertEqual(talk(s, get(extra="JA4_CIPHER: x\r\n"))[0], status)
        for e in self.httpd.log_since(off, 2):
            self.check(e, {}, "<env:", "<note:")

    def test_renegotiation(self):
        relay = self.relay(self.p["main"])
        s = self.conn(relay.port, ctx=client_context(TLS12))
        off = self.httpd.log_size()
        dumps = [parse_dump(talk(s, get(path))[1])
                 for path in ("/dump", "/reneg", "/dump")]
        entries = self.httpd.log_since(off, 3)
        self.assertEqual([e["cipher"] for e in entries],
                         [self.OLD, self.NEW, self.NEW])
        # read before the renegotiation that the second request causes
        for d, cipher in zip(dumps, (self.OLD, self.OLD, self.NEW)):
            self.check(d, self.want(relay, cipher))

        # after an internal redirect, the new one
        s = self.conn(self.p["main"], ctx=client_context(TLS12))
        d = parse_dump(talk(s, get("/reneg-redir"))[1])
        self.assertEqual(d["env:REDIRECT_JA4_CIPHER"], self.OLD)
        self.assertEqual(d["env:JA4_CIPHER"], self.NEW)
        self.assertEqual(d["note:JA4_CIPHER"], self.NEW)

        # refused after the renegotiation, without getting to a handler
        s = self.conn(self.p["main"], ctx=client_context(TLS12))
        self.assertEqual(talk(s, get("/reneg-denied"))[0], 403)
        self.assertEqual(s.cipher()[0], self.NEW)
        d = parse_dump(talk(s, get())[1])
        self.assertEqual(d["env:JA4_CIPHER"], self.NEW)

        # the same with an ErrorDocument
        s = self.conn(self.p["errdoc"], ctx=client_context(TLS12))
        status, body = talk(s, get("/reneg-denied"))
        self.assertEqual(status, 403)
        d = parse_dump(body)
        self.assertEqual(d["env:REDIRECT_JA4_CIPHER"], self.OLD)
        self.assertEqual(d["env:JA4_CIPHER"], self.NEW)

    def test_renegotiation_before_http2_upgrade(self):
        upgrade = ("Connection: Upgrade, HTTP2-Settings\r\n"
                   "Upgrade: h2\r\nHTTP2-Settings: AAMAAABk\r\n")
        # with empty SETTINGS
        preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + b"\0\0\0\4\0\0\0\0\0"
        s = self.conn(self.p["main"], ctx=client_context(TLS12))
        s.sendall(get("/reneg", extra=upgrade).encode())
        self.read_101(s)
        s.sendall(preface)                  # the request is now stream 1
        self.assertEqual(self.h2_cipher(s), self.NEW)
        self.assertEqual(s.cipher()[0], self.NEW)

        # "OPTIONS *" switches before any handler runs. Neither it nor the SNI
        # vhost exports the cipher, but a later stream does.
        s = self.conn(self.p["main"], "nocipher.test", client_context(TLS12))
        self.assertEqual(talk(s, get("/reneg-denied"))[0], 403)
        # HPACK: GET, https, /dump, a.test
        block = b"\x82\x87\x04\x05/dump\x01\x06a.test"
        # All at once: httpd closes an upgraded connection as soon as it has
        # nothing to do, which may be before we get to send stream 3.
        s.sendall(("OPTIONS * HTTP/1.1\r\nHost: nocipher.test\r\n%s\r\n"
                   % upgrade).encode() + preface
                  + len(block).to_bytes(3, "big") + b"\1\5\0\0\0\3" + block)
        self.read_101(s)
        self.assertEqual(self.h2_cipher(s), self.NEW)

    def read_101(self, s):
        head = b""
        while b"\r\n\r\n" not in head:
            data = s.recv(1)
            self.assertTrue(data, head)
            head += data
        self.assertIn(b" 101 ", head.splitlines()[0])

    def h2_cipher(self, s):
        """From the dump in the DATA frames. Not from the log: httpd may write
        the entry of a stream only when the connection ends."""
        data = b""
        while True:
            m = re.search(rb"env:JA4_CIPHER=(.*)\n", data)
            if m:
                return m.group(1).decode()
            more = s.recv(65536)
            self.assertTrue(more, data)
            data += more

    def test_modsecurity_phase1(self):
        if not have_module("security2"):
            self.skipTest("ModSecurity v2 is not installed")
        ours = "LoadModule tls_ja4_module %s\n" % MODULE
        theirs = load("unique_id") + load("security2")
        for order in (ours + theirs, theirs + ours):
            with self.subTest(first=order.split()[1]):
                port = free_port()
                httpd = Httpd(
                    "Listen 127.0.0.1:%d\nJA4Engine On\nJA4ExportCipher On\n"
                    "SSLEngine on\nSSLCipherSuite %s\n"
                    "SecRuleEngine On\nSecAuditEngine Off\nSecDataDir %s\n"
                    "SecTmpDir %s\n"
                    'SecRule ENV:JA4_CIPHER "@streq %s" '
                    '"id:1,phase:1,deny,status:403"\n'
                    % (port, self.OLD, TMP, TMP, self.OLD), first=order)
                self.addCleanup(httpd.stop)
                for version, status in ((TLS12, 403), (TLS13, 200)):
                    s = self.conn(port, ctx=client_context(version))
                    self.assertEqual(talk(s, get())[0], status)


if __name__ == "__main__":
    unittest.main()

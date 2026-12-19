# mod_tls_ja4

An Apache httpd module that computes the JA4 fingerprint of TLS clients and
exports it as environment variables and request notes, for logging, for
ModSecurity rules and for applications. On request, it also exports the cipher
suite in use.

This is an independent project. It is not affiliated with, endorsed by or
sponsored by FoxIO. JA4 is a trademark of FoxIO. There is a sister module for
nginx: [ngx_http_ja4](https://github.com/digitalwave/ngx_http_ja4).

## What it covers

JA4 for incoming TLS over TCP that `mod_ssl` terminates, with HTTP/1.x and
HTTP/2. Not covered:

- QUIC, DTLS and outgoing proxy connections
- the original-order variants (`JA4_o`, `JA4_ro`)
- blocking: the module only exports values
- all other JA4+ methods (JA4S, JA4H and so on). They are under a different
  licence, the FoxIO License 1.1, and will not be added.

A JA4 fingerprint describes a TLS stack, not an application. Different programs
that use the same library can share one, it changes when a client is updated,
and a client can imitate another one. Use it as one signal among others.

## Build

Requires httpd 2.4.58 or later, OpenSSL 3.0 or later, and `mod_ssl`. Tested on
Debian 12 and 13 and Ubuntu 24.04:

```sh
sudo apt install apache2-dev libssl-dev gcc make autoconf
autoreconf -fi
./configure
make
sudo make install
```

`autoreconf` creates `configure`; it is only needed in a git checkout.
`configure` checks the requirements and stores the settings in `config.mk`.

| To | Use |
|---|---|
| build for another httpd | `./configure --with-apxs=/path/to/apxs` |
| use an OpenSSL in another place | `./configure CPPFLAGS=-I/path/include LDFLAGS=-L/path/lib` |
| set compiler flags | `./configure CFLAGS="-O2 -g"` |
| install into a staging directory (absolute path), for packages | `make install DESTDIR=/tmp/stage` |
| remove the built files, or the configuration too | `make clean`, `make distclean` |

`apxs` compiles the module with the compiler and flags of httpd, adds yours, and
decides where the module is installed; `CC` and `--prefix` have no effect on it.
Flags that the linker needs as well, such as `-fsanitize=address`, must also be
in `LDFLAGS`. Use the same OpenSSL as `mod_ssl`.

Without autoconf, plain `make` works too. If `apxs` is not in the `PATH`, or to
build for another httpd, name it in both steps, and run `make clean` before:

```sh
make APXS=/path/to/apxs
sudo make install APXS=/path/to/apxs
```

Then load it. The position relative to other `LoadModule` lines does not matter:

```apache
LoadModule tls_ja4_module /usr/lib/apache2/modules/mod_tls_ja4.so
```

## Configuration

| Directive | Context | Default | Meaning |
|---|---|---|---|
| `JA4Engine On\|Off` | server, vhost | `Off` | Export the variables for requests of this vhost |
| `JA4ExportRaw On\|Off` | server, vhost | `Off` | Also export the raw fingerprint |
| `JA4ExportCipher On\|Off` | server, vhost | `Off` | Also export the negotiated cipher suite. Needs `JA4Engine On` |
| `JA4VarPrefix string` | server, vhost | empty | Put before every variable and note name; up to 32 characters from `[A-Za-z0-9_]`, not starting with `HTTP_`, which is reserved for request headers. `""` removes an inherited prefix |
| `JA4MaxHelloSize bytes` | global | 16384 | Larger ClientHellos are not analysed; 512 to 131072 |
| `JA4MaxRawSize bytes` | global | 4096 | Longer raw fingerprints are not exported; 128 to 65536 |

Vhosts inherit the server settings and can override them. If no server enables
the engine, the module does nothing on connections. If one does and `mod_ssl` is
not loaded, httpd refuses to start.

## Exported values

Each is set in the request environment and in the request notes, with the prefix
in front if there is one.

| Name | Set when |
|---|---|
| `JA4_STATUS` | always, on TLS requests with the engine on |
| `JA4` | the status is `ok` |
| `JA4_RAW` | the status is `ok`, raw export is on and the size limit is met |
| `JA4_RAW_OVERSIZE` = `1` | raw export is on, but the limit was exceeded; the status stays `ok` |
| `JA4_CIPHER` | cipher export is on, whatever the status |

| `JA4_STATUS` | Meaning |
|---|---|
| `ok` | fingerprint available |
| `oversize` | the ClientHello is larger than `JA4MaxHelloSize` |
| `error` | a ClientHello was seen, but processing it failed; the reason is in the error log at level `debug` |
| `missing` | the module never saw a ClientHello |

A TLS request without `JA4` always has a status other than `ok`. Plain HTTP
requests get none of these variables. No value is ever taken from a request
header.

The values, except `JA4_CIPHER`, come from the first ClientHello of the
connection and are the same for all its requests. They are also present on
requests that httpd refuses while reading them. Until httpd knows the vhost of a
request, the settings of the vhost chosen by SNI apply. A request without a
`Host`, or with one that matches no vhost, belongs to the default vhost (the
first one for that address and port), whatever the SNI said. Clients can choose
to end up there, so enable the engine in the default vhost as well. After an
internal redirect or an `ErrorDocument`, httpd also adds copies with `REDIRECT_`
in front to the environment. Subrequests inherit the environment, but not the
notes.

### Cipher suite

`JA4_CIPHER` is not part of JA4: it is what client and server agreed on, not what
the client offered. The value is that of `mod_ssl`'s `SSL_CIPHER`, for example
`ECDHE-RSA-AES256-GCM-SHA384` or `TLS_AES_256_GCM_SHA384`. It is there because
`mod_ssl` sets its own variable too late for ModSecurity phase 1.

The value is read at the start of each request. A per-directory `SSLCipherSuite`
can make a TLS 1.2 connection renegotiate after that. The variable, and so
ModSecurity phase 1, then still has the old cipher, while `%{SSL_CIPHER}x` in the
log shows the new one. Later requests on the connection get the new one.

### Log

```apache
JA4Engine On
JA4ExportCipher On
LogFormat "%v %h %t \"%r\" %>s %{JA4_STATUS}e %{JA4}e %{JA4_CIPHER}e %{SSL_CIPHER}x" ja4
GlobalLog ${APACHE_LOG_DIR}/ja4.log ja4
```

### Working with ModSecurity v2

ModSecurity v2 sees the values as `ENV:JA4`, `ENV:JA4_STATUS` and so on, from
phase 1. With `JA4VarPrefix TLS_`, the name is `ENV:TLS_JA4`. The rule ids below
are examples.

Always add a rule for TLS clients without a fingerprint. They have no `JA4`
variable, so no rule on `JA4` ever matches them:

```apache
SecRule ENV:JA4_STATUS "!@streq ok" \
    "id:10001,phase:1,pass,log,msg:'No JA4 fingerprint: %{ENV.JA4_STATUS}'"
```

This rule does not match plain HTTP requests, or vhosts with the engine off,
because they have no `JA4_STATUS` at all.

Block one fingerprint:

```apache
SecRule ENV:JA4 "@streq t13d1516h2_8daaf6152771_e5627efa2ab1" \
    "id:10002,phase:1,deny,status:403,log,msg:'Listed JA4 fingerprint'"
```

Block a list of them. `ja4-deny.data` is next to the rule file and has one
fingerprint per line; lines starting with `#` are comments. Reload httpd after
changing it:

```apache
SecRule ENV:JA4 "@pmFromFile ja4-deny.data" \
    "id:10003,phase:1,deny,status:403,log,msg:'Listed JA4: %{ENV.JA4}'"
```

Compare the fingerprint with what the client says about itself. Browsers offer
ALPN, so `00` in the ALPN slot in the JA4 fingerprint does not fit a browser's
`User-Agent`:

```apache
SecRule REQUEST_HEADERS:User-Agent "@rx (?:Chrome|Firefox|Safari)/" \
    "id:10004,phase:1,pass,log,msg:'Browser without ALPN: %{ENV.JA4}',chain"
    SecRule ENV:JA4 "@rx ^t[0-9s][0-9][di][0-9]{4}00_"
```

Compare the fingerprint with what the client says about itself. Modern browsers
offer HTTP/2 ALPN, so `h1` in the ALPN slot in the JA4 fingerprint does not fit
a browser's `User-Agent` above certain browser versions. The browser versions
we are checking are Chrome (including Edge, Opera and other Chromium browsers),
Chrome on iOS, Firefox and Firefox on iOS: version 100 (2022) or later. Safari:
version 15 (2021) or later. This is read from the Version/ token, because
Safari’s own Safari/605.1.15 number is the WebKit build, not the browser
version. Android WebView sends Version/4.0, so its Chrome/ token is what gets
checked. It may be ok to check `00` and `h1` together, but they are kept
separate as examples. The reason being with `h1` there are likely more false
positives: older inspection proxies between the client and the server,
enterprise policies enforcing HTTP/1.1 etc. Review the logs before you enforce
this rule with a `deny`.

```apache
SecRule REQUEST_HEADERS:User-Agent "@rx (?:Chrome|CriOS|Firefox|FxiOS)/[1-9][0-9]{2,}\.|Version/(?:1[5-9]|[2-9][0-9])(?:\.[0-9]+)* (?:Mobile/[^ ]+ )?Safari/" \
    "id:10005,phase:1,pass,log,msg:'Modern Browser without h2 ALPN: %{ENV.JA4}',chain"
    SecRule ENV:JA4 "@rx ^t[0-9s][0-9][di][0-9]{4}h1_"
```

Compare the fingerprint with what the client says about itself. Browsers offer
TLS 1.3 since 2018 (2019 in the case of Safari). The browser version is not
checked here, because tools often copy old User-Agents. There is a chance for
false positives with devices that cannot be updated (iOS < 12.2, Android 4.x,
old smart TVs and consoles).

```apache
SecRule REQUEST_HEADERS:User-Agent "@rx (?:Chrome|Firefox|Safari)/" \
    "id:10006,phase:1,pass,log,msg:'Browser User-Agent without TLS 1.3: %{ENV.JA4}',chain"
    SecRule ENV:JA4 "@rx ^t(?:1[0-2]|s[23]|00)"
```

Log clients that use RSA key exchange, which has no forward secrecy. This needs
`JA4ExportCipher On`, and a server that still accepts such ciphers:

```apache
SecRule ENV:JA4_CIPHER "@rx ^(?:AES|ARIA|CAMELLIA)" \
    "id:10007,phase:1,pass,log,msg:'RSA key exchange: %{ENV.JA4_CIPHER}'"
```

Before you block anything:

- Log first, and look at who matches. A fingerprint identifies client software,
  not a user: blocking the one of a common browser or of a package manager
  blocks everybody who uses it.
- A client can imitate the fingerprint of another one. A match is a hint, best
  combined with others.
- Behind a proxy or CDN that terminates TLS, the fingerprint is that of the
  proxy. Likewise, a TLS-inspecting proxy on the client's side hides the
  browser, and the rule with `User-Agent` may match it.

## Limits

- OpenSSL has one message callback per connection, and this module uses it. If
  another module replaces it before the ClientHello arrives, the status is
  `missing`. Cooperation with other users of the callback is not guaranteed.
- `JA4MaxHelloSize` limits the work of this module, not the memory OpenSSL
  uses: OpenSSL has already buffered the whole message by then.
- If OpenSSL rejects a ClientHello before it calls the callback, for example for
  its size, the module never sees it. The handshake fails and there is no
  request either.
- OpenSSL 3.x accepts SSLv2-format hellos. They have no JA4; the status is
  `missing`.
- In httpd releases that still support `SSLEngine optional` (TLS upgrade within
  HTTP), the request that asks for the upgrade arrives as plain HTTP and gets
  no variables. This mode is not tested.

## Tests

```sh
make check          # parser, with ASan and UBSan
make fuzz           # libFuzzer, needs clang; FUZZ_TIME=60 (seconds)
make integration    # private httpd instances on loopback
make cppcheck       # static analysis, needs cppcheck
```

`make integration` must not run as root. It needs Python 3, the `openssl`
command and, for some cases, curl with HTTP/2 and ModSecurity v2. Cases that
cannot run are reported as skipped, with the reason.

## Security reports

Please do not open a public issue for a vulnerability. If you found anything,
please send it to modsecurity@digitalwave.hu.

## Author and licence

Author and maintainer: Ervin Hegedus <airween@digitalwave.hu>

Copyright 2026 Digitalwave Hungary Ltd. Licensed under the Apache License,
Version 2.0; see [LICENSE](LICENSE) and [NOTICE](NOTICE). The JA4 method is by
FoxIO, under the
[BSD 3-Clause licence](https://github.com/FoxIO-LLC/ja4/blob/main/LICENSE-JA4).

The code was written with the assistance of Claude Fable (Anthropic).

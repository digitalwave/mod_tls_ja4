# Design notes

`README.md` says what the module does; this file records how, and what was
checked on the way.

## History

- The code was written from a requirements document of the maintainer, FoxIO's
  `JA4.md`, the TLS RFCs and the httpd, APR, OpenSSL and ModSecurity v2 sources
  and headers.
- The author of that document had read two existing JA4 modules for httpd. It
  therefore states behaviour only. While writing this code, neither those
  modules nor any other JA4 implementation was opened.

## Facts checked

- `pre_handshake` first appears in httpd 2.4.19.
- Debian 12, 13 and sid and Ubuntu 24.04 ship `mod_ssl.h` but not
  `mod_ssl_openssl.h`. The module includes the header when it is there, and
  otherwise declares the one hook itself.
- OpenSSL 3.x accepts an SSLv2-format ClientHello and reports it with content
  type 0 and version 2. OpenSSL 4.1.1 no longer has that code.
- Lifetime: httpd 2.4.58 frees the `SSL` at shutdown or in a cleanup of
  the connection pool; current 2.4.x always does it in that cleanup. Cleanups
  run before the pool's memory is released, so the callback cannot see freed
  connection state.
- HTTP/2 streams run in worker threads. httpd 2.4.58 frees the `SSL` as soon as
  I/O on the connection fails, even if such threads are still running; current
  2.4.x defers that to the pool cleanup for this reason. So the request hooks do
  not touch the `SSL`: what they need is copied to the connection state first.
  The one exception is described under "Cipher".

## Decisions

**Connection vhost.** `mod_ssl` keeps the vhost chosen by SNI in a private
structure; `c->base_server` stays the default vhost. The module finds it again
with `SSL_get_servername()` and `ap_vhost_iterate_given_conn()`, using the same
name comparison as `mod_ssl`. Rejected: the `init_server` hook, which would mean
declaring a second hook locally.

**When to export.** `pre_read_request` exports with the connection's vhost,
`post_read_request` replaces that with the request's vhost. A request refused
after the vhost was chosen reaches neither again. It either gets a plain error
response, where `insert_error_filter` runs the same idempotent step, or an
`ErrorDocument`, where `post_read_request` of the redirected request corrects
the original one first, including the `REDIRECT_` copies httpd made. Both come
before the log entry, so no `log_transaction` hook is needed.

**Cipher.** `JA4_CIPHER` comes from `ap_ssl_var_lookup()`, httpd's public
interface to `mod_ssl`, which reads the `SSL`. The first lookup is after the
handshake, in `process_connection`, and its result is kept with the connection.
Requests of HTTP/1.x run in the thread of the connection, where the lookup is
safe. They all repeat it, whatever their vhost exports, because a renegotiation
may have changed the cipher, and update the copy. HTTP/2 streams only read the
copy: `mod_ssl` refuses to renegotiate for them, so it stays current. With
`H2Upgrade On`, an HTTP/1.1 request can renegotiate and then switch to HTTP/2,
so a handler hook updates the copy once more before httpd's own handler does the
switch. For `OPTIONS *`, httpd switches earlier, but also before any
renegotiation of that request. If there is no connection state at all, an
HTTP/1.x request looks the cipher up itself, and a stream gets no `JA4_CIPHER`.
Neither is expected to happen, because `pre_handshake` creates the state for
every incoming TLS connection.

**Was a vhost chosen?** For a refused request whose `r->server` is still the
default vhost, httpd has no flag for this. Two signs are used:

- Accepting a host name, matching or not, replaces `r->hostname` with a new
  string, so one that is not the string parsed from the request URI means that
  the choice was made.
- Without a host name, or with an empty one in the request URI, the `HTTP_IN`
  filter tells: HTTP/1.x adds it after reading the headers and right before
  choosing the vhost. HTTP/2 adds it later, but `mod_http2` creates no request
  without a host name.

Known exceptions, where the settings of the connection's vhost stay although
httpd has settled on the default vhost. Both need a refused request:

- a malformed `Host` with `StrictHostCheck On`; without it, httpd stops before
  choosing
- an all-digit host in an absolute request URI with
  `HttpProtocolOptions Unsafe`, which keeps the old string

**`HTTP_` prefix.** Refused, because CGI-type handlers fill `HTTP_*` from request
headers.

**Order.** The hooks use `APR_HOOK_REALLY_FIRST - 1`. APR sorts by number first,
so this precedes ModSecurity whatever the `LoadModule` order.

**SSLv2-format hello.** It closes the capture as `missing`. Otherwise the
ClientHello of a later renegotiation would be taken for the first one.

**Empty lists in `JA4_RAW`** are empty strings between the separators, for
example `t12i010000_002f_`.

**Subrequests** inherit the environment but not the notes, because httpd
creates those empty.

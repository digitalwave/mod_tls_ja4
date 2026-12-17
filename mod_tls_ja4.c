/*
 * Copyright 2026 Digitalwave Hungary Ltd.
 * Author: Ervin Hegedus <airween@digitalwave.hu>
 * SPDX-License-Identifier: Apache-2.0
 *
 * mod_tls_ja4: export the JA4 fingerprint of TLS clients.
 *
 * The ClientHello is captured once per connection, from OpenSSL's message
 * callback. Each request then gets the result in its environment and notes,
 * under the settings of its own vhost. See docs/DESIGN.md.
 */
#include "httpd.h"
#include "http_config.h"
#include "http_connection.h"
#include "http_core.h"
#include "http_log.h"
#include "http_protocol.h"
#include "http_request.h"
#include "http_ssl.h"
#include "http_vhost.h"
#include "mod_core.h"
#include "apr_lib.h"
#include "apr_optional_hooks.h"
#include "apr_strings.h"

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

#if defined(__has_include)
#if __has_include("mod_ssl_openssl.h")
#define JA4_HAVE_MOD_SSL_OPENSSL_H
#endif
#endif

#ifdef JA4_HAVE_MOD_SSL_OPENSSL_H
#include "mod_ssl_openssl.h"
#else
/* Distributions ship mod_ssl.h without mod_ssl_openssl.h. This is the public
 * declaration from there, available since httpd 2.4.19. */
#include "mod_ssl.h"
APR_DECLARE_EXTERNAL_HOOK(ssl, SSL, int, pre_handshake,
                          (conn_rec *c, SSL *ssl, int is_proxy))
#endif

#include "ja4_parser.h"

#ifndef SSL2_VERSION
#define SSL2_VERSION 0x0002
#endif
#define SSLV2_CLIENT_HELLO 1

#define DEFAULT_MAX_HELLO 16384
#define MIN_MAX_HELLO     512
#define MAX_MAX_HELLO     131072
#define DEFAULT_MAX_RAW   4096
#define MIN_MAX_RAW       128
#define MAX_MAX_RAW       65536
#define MAX_PREFIX_LEN    32

/* ModSecurity v2 runs phase 1 in post_read_request at APR_HOOK_REALLY_FIRST.
 * APR sorts hooks by this number before anything else. */
#define JA4_HOOK_FIRST    (APR_HOOK_REALLY_FIRST - 1)

#define UNSET (-1)

APLOG_USE_MODULE(tls_ja4);

typedef struct {
    int engine;
    int export_raw;
    int export_cipher;
    const char *prefix;         /* NULL: not set */
    apr_size_t max_hello;       /* 0: not set; used in the main server only */
    apr_size_t max_raw;         /* likewise */
} ja4_server_cfg;

/* Lives in the pool of the main connection. Written while the handshake runs,
 * which is before any request exists, and only read afterwards. The exception
 * is the cipher: see refresh_cipher(). */
typedef struct {
    conn_rec *c;
    SSL *ssl;                   /* not for use in request hooks */
    int tls;                    /* the handshake is over, and it was TLS */
    int done;                   /* first ClientHello seen: nothing changes */
    const char *status;
    const char *ja4;
    const char *raw;
    int raw_oversize;
    const char *cipher;         /* NULL until known */
    server_rec *vhost;          /* chosen by SNI; NULL until known */
} ja4_conn;

typedef struct {
    int tls;
    int vhost_final;            /* httpd has chosen r->server */
    const ja4_server_cfg *exported;
} ja4_req;

static const char *const var_names[] = {
    "JA4_STATUS", "JA4", "JA4_RAW", "JA4_RAW_OVERSIZE", "JA4_CIPHER", NULL
};

/* Set in post_config, constant while requests are served. */
static struct {
    int capture;
    int want_raw;
    int want_cipher;
    apr_size_t max_hello;
    apr_size_t max_raw;
    int ex_idx;
} ja4_global = { 0, 0, 0, DEFAULT_MAX_HELLO, DEFAULT_MAX_RAW, -1 };

static ja4_server_cfg *server_cfg(server_rec *s)
{
    return ap_get_module_config(s->module_config, &tls_ja4_module);
}

/* ------------------------------------------------------------------------
 * Capture
 */

static void process_hello(ja4_conn *conn, const unsigned char *msg, size_t len)
{
    ja4_result_t res;
    ja4_rc_t rc;

    if (len > ja4_global.max_hello) {
        conn->status = "oversize";
        ap_log_cerror(APLOG_MARK, APLOG_DEBUG, 0, conn->c,
                      "JA4: ClientHello of %" APR_SIZE_T_FMT " bytes is above "
                      "JA4MaxHelloSize", (apr_size_t)len);
        return;
    }

    conn->status = "error";
    rc = ja4_parse(msg, len, ja4_global.want_raw, ja4_global.max_raw, &res);
    if (rc != JA4_RC_OK) {
        ap_log_cerror(APLOG_MARK, APLOG_DEBUG, 0, conn->c,
                      "JA4: no fingerprint: %s", ja4_rc_str(rc));
        return;
    }
    conn->ja4 = apr_pstrdup(conn->c->pool, res.ja4);
    if (res.raw) {
        conn->raw = apr_pstrmemdup(conn->c->pool, res.raw, res.raw_len);
    }
    conn->raw_oversize = res.raw_oversize;
    ja4_result_clear(&res);
    conn->status = "ok";
    ap_log_cerror(APLOG_MARK, APLOG_TRACE1, 0, conn->c, "JA4: %s", conn->ja4);
}

static void msg_callback(int write_p, int version, int content_type,
                         const void *buf, size_t len, SSL *ssl, void *arg)
{
    const unsigned char *msg = buf;
    ja4_conn *conn;
    int sslv2;

    (void)arg;                  /* another module may have replaced it */

    if (write_p || len == 0 || ja4_global.ex_idx < 0) {
        return;
    }
    sslv2 = content_type == 0 && version == SSL2_VERSION
            && msg[0] == SSLV2_CLIENT_HELLO;
    if (!sslv2 && (content_type != SSL3_RT_HANDSHAKE
                   || msg[0] != SSL3_MT_CLIENT_HELLO)) {
        return;
    }
    conn = SSL_get_ex_data(ssl, ja4_global.ex_idx);
    if (!conn || conn->done) {
        return;
    }
    conn->done = 1;
    if (sslv2) {
        ap_log_cerror(APLOG_MARK, APLOG_DEBUG, 0, conn->c,
                      "JA4: SSLv2-format ClientHello, no fingerprint");
        return;                 /* stays "missing" */
    }

    /* A failure in here must not show up in OpenSSL's own error handling. */
    ERR_set_mark();
    process_hello(conn, msg, len);
    ERR_pop_to_mark();
}

static int ja4_pre_handshake(conn_rec *c, SSL *ssl, int is_proxy)
{
    ja4_conn *conn;

    if (is_proxy || !ja4_global.capture) {
        return DECLINED;
    }
    conn = apr_pcalloc(c->pool, sizeof(*conn));
    conn->c = c;
    conn->ssl = ssl;
    conn->status = "missing";
    ap_set_module_config(c->conn_config, &tls_ja4_module, conn);

    if (ja4_global.ex_idx < 0) {
        return DECLINED;
    }
    ERR_set_mark();
    if (SSL_set_ex_data(ssl, ja4_global.ex_idx, conn) == 1) {
        SSL_set_msg_callback(ssl, msg_callback);
    }
    else {
        ap_log_cerror(APLOG_MARK, APLOG_DEBUG, 0, c,
                      "JA4: cannot attach to the connection");
    }
    ERR_pop_to_mark();
    return DECLINED;
}

/* The comparison mod_ssl does for the name sent in SNI. */
static int vhost_matches(void *baton, conn_rec *c, server_rec *s)
{
    void **arg = baton;
    const char *name = arg[0];
    apr_array_header_t *names;
    int i;

    (void)c;
    if (s->server_hostname && !strcasecmp(name, s->server_hostname)) {
        goto found;
    }
    names = s->names;
    for (i = 0; names && i < names->nelts; i++) {
        const char *alias = APR_ARRAY_IDX(names, i, const char *);

        if (alias && !strcasecmp(name, alias)) {
            goto found;
        }
    }
    names = s->wild_names;
    for (i = 0; names && i < names->nelts; i++) {
        const char *alias = APR_ARRAY_IDX(names, i, const char *);

        if (alias && !ap_strcasecmp_match(name, alias)) {
            goto found;
        }
    }
    return 0;

found:
    arg[1] = s;
    return 1;
}

/* Ask mod_ssl for the current cipher and keep a copy. Only for the thread of
 * the main connection. */
static void update_cipher(ja4_conn *conn, request_rec *r)
{
    conn_rec *c = conn->c;
    const char *now = ap_ssl_var_lookup(r ? r->pool : c->pool,
                                        r ? r->server : c->base_server, c, r,
                                        "SSL_CIPHER");

    /* A keep-alive connection must not collect a copy per request. */
    if (now && *now && (!conn->cipher || strcmp(now, conn->cipher))) {
        conn->cipher = apr_pstrdup(c->pool, now);
    }
}

/* Runs after mod_ssl has done the handshake and before any request is read,
 * in the thread of the main connection. */
static int ja4_process_connection(conn_rec *c)
{
    ja4_conn *conn;
    const char *name;
    void *arg[2];

    if (c->master) {
        return DECLINED;
    }
    conn = ap_get_module_config(c->conn_config, &tls_ja4_module);
    /* mod_ssl frees the SSL object if the client spoke plain HTTP. */
    if (!conn || conn->vhost || !ap_ssl_conn_is_ssl(c)) {
        return DECLINED;
    }
    conn->tls = 1;
    conn->vhost = c->base_server;
    if (ja4_global.want_cipher) {
        update_cipher(conn, NULL);
    }
    name = SSL_get_servername(conn->ssl, TLSEXT_NAMETYPE_host_name);
    if (name) {
        arg[0] = (void *)name;
        arg[1] = NULL;
        if (ap_vhost_iterate_given_conn(c, vhost_matches, arg)) {
            conn->vhost = arg[1];
        }
    }
    return DECLINED;
}

/* ------------------------------------------------------------------------
 * Export
 */

static ja4_conn *conn_of(request_rec *r)
{
    conn_rec *c = r->connection->master ? r->connection->master
                                        : r->connection;

    return ap_get_module_config(c->conn_config, &tls_ja4_module);
}

static ja4_req *req_of(request_rec *r)
{
    ja4_req *req = ap_get_module_config(r->request_config, &tls_ja4_module);

    if (!req) {
        ja4_req *prev = r->prev ? ap_get_module_config(r->prev->request_config,
                                                       &tls_ja4_module)
                                : NULL;

        req = apr_pcalloc(r->pool, sizeof(*req));
        /* In httpd, apr_pcalloc() does not return NULL: it aborts. */
        if (prev) {
            /* cppcheck-suppress nullPointerRedundantCheck */
            req->tls = prev->tls;
        }
        else {
            /* Our own record first: mod_ssl's answer depends on its SSL
             * object, which does not live as long as the connection. */
            ja4_conn *conn = conn_of(r);

            /* cppcheck-suppress nullPointerRedundantCheck */
            req->tls = (conn && conn->tls) || ap_ssl_conn_is_ssl(r->connection);
        }
        ap_set_module_config(r->request_config, &tls_ja4_module, req);
    }
    return req;
}

/* For a request that never reached post_read_request and has r->server at its
 * initial value: has httpd looked at the host name, so that the default vhost
 * is its choice? There is no flag for it. */
static int default_vhost_chosen(request_rec *r)
{
    const char *host = apr_table_get(r->headers_in, "Host");
    ap_filter_t *f;

    if (r->hostname && *r->hostname) {
        /* Accepting a host name replaces the string from the request URI. This
         * includes names that match no vhost. */
        return r->hostname != r->parsed_uri.hostname;
    }
    if (!r->hostname && host && *host) {
        return 0;               /* not read in full, or malformed */
    }
    /* No host name, or an empty one in the request URI, for which httpd ignores
     * the Host header. HTTP/1.x adds this filter between reading the
     * headers and choosing the vhost, and drops it if reading failed. */
    for (f = r->input_filters; f; f = f->next) {
        if (f->frec == ap_http_input_filter_handle) {
            return 1;
        }
    }
    return 0;
}

/* The vhost whose settings apply to this request now. */
static server_rec *settings_vhost(request_rec *r)
{
    server_rec *base = r->connection->base_server;
    request_rec *first = r;
    ja4_conn *conn;

    while (first->prev || first->main) {
        first = first->prev ? first->prev : first->main;
    }
    if (r->server != base || req_of(first)->vhost_final) {
        return r->server;
    }
    if (default_vhost_chosen(first)) {
        req_of(first)->vhost_final = 1;
        return r->server;
    }
    conn = conn_of(r);
    return conn && conn->vhost ? conn->vhost : r->server;
}

/* Call this wherever a renegotiation may have changed the cipher. Streams of
 * HTTP/2 run in other threads, where httpd may free the SSL object during the
 * lookup. They use the copy as it is: they cannot renegotiate. */
static void refresh_cipher(request_rec *r)
{
    ja4_conn *conn;

    if (ja4_global.want_cipher && !r->connection->master
        && (conn = conn_of(r)) != NULL) {
        update_cipher(conn, r);
    }
}

/* NULL if unknown. */
static const char *cipher_of(request_rec *r, ja4_conn *conn)
{
    const char *cipher;

    if (conn) {
        return conn->cipher;
    }
    if (r->connection->master) {
        return NULL;
    }
    cipher = ap_ssl_var_lookup(r->pool, r->server, r->connection, r,
                               "SSL_CIPHER");
    return cipher && *cipher ? cipher : NULL;
}

static void set_var(request_rec *r, const ja4_server_cfg *cfg,
                    const char *name, const char *value)
{
    const char *key = apr_pstrcat(r->pool, cfg->prefix, name, NULL);

    value = apr_pstrdup(r->pool, value);
    apr_table_setn(r->subprocess_env, key, value);
    apr_table_setn(r->notes, key, value);
}

static void unset_vars(request_rec *r, const ja4_server_cfg *cfg)
{
    int i;

    for (i = 0; var_names[i]; i++) {
        const char *key = apr_pstrcat(r->pool, cfg->prefix, var_names[i], NULL);

        apr_table_unset(r->subprocess_env, key);
        apr_table_unset(r->notes, key);
    }
}

/* Make the exported variables match the vhost that applies now. Does nothing
 * if they already do. Returns the settings that were replaced, if any. */
static const ja4_server_cfg *sync_request(request_rec *r)
{
    const ja4_server_cfg *cfg, *old;
    ja4_req *req;
    ja4_conn *conn;
    const char *cipher;

    if (!ja4_global.capture) {
        return NULL;
    }
    req = req_of(r);
    if (!req->tls) {
        return NULL;
    }
    cfg = server_cfg(settings_vhost(r));
    old = req->exported;
    if (cfg == old) {
        return NULL;
    }
    if (old && old->engine) {
        unset_vars(r, old);
    }
    req->exported = cfg;
    if (!cfg->engine) {
        return old;
    }

    unset_vars(r, cfg);
    conn = conn_of(r);
    if (cfg->export_cipher && (cipher = cipher_of(r, conn)) != NULL) {
        set_var(r, cfg, "JA4_CIPHER", cipher);
    }
    if (!conn) {
        set_var(r, cfg, "JA4_STATUS", "missing");
        return old;
    }
    set_var(r, cfg, "JA4_STATUS", conn->status);
    if (conn->ja4) {
        set_var(r, cfg, "JA4", conn->ja4);
        if (cfg->export_raw) {
            if (conn->raw) {
                set_var(r, cfg, "JA4_RAW", conn->raw);
            }
            else if (conn->raw_oversize) {
                set_var(r, cfg, "JA4_RAW_OVERSIZE", "1");
            }
        }
    }
    return old;
}

static void ja4_pre_read_request(request_rec *r, conn_rec *c)
{
    (void)c;
    refresh_cipher(r);
    sync_request(r);
}

static int ja4_post_read_request(request_rec *r)
{
    const ja4_server_cfg *old, *now;
    int i;

    if (!ja4_global.capture) {
        return DECLINED;
    }
    refresh_cipher(r);          /* for internal redirects */
    if (!r->prev) {
        req_of(r)->vhost_final = 1;
    }
    else if ((old = sync_request(r->prev)) != NULL) {
        /* The original request was refused right after its vhost was chosen.
         * httpd has copied its old variables with REDIRECT_ in front. */
        now = req_of(r->prev)->exported;
        for (i = 0; old->engine && var_names[i]; i++) {
            apr_table_unset(r->subprocess_env,
                            apr_pstrcat(r->pool, "REDIRECT_", old->prefix,
                                        var_names[i], NULL));
        }
        for (i = 0; now->engine && var_names[i]; i++) {
            const char *key = apr_pstrcat(r->pool, now->prefix, var_names[i],
                                          NULL);
            const char *value = apr_table_get(r->prev->subprocess_env, key);

            if (value) {
                apr_table_setn(r->subprocess_env,
                               apr_pstrcat(r->pool, "REDIRECT_", key, NULL),
                               value);
            }
        }
    }
    sync_request(r);
    return DECLINED;
}

/* This request may have renegotiated. httpd's own handler, which comes next, may
 * switch to HTTP/2; from then on, nothing updates the copy. */
static int ja4_handler(request_rec *r)
{
    refresh_cipher(r);
    return DECLINED;
}

/* A request refused between the choice of its vhost and post_read_request gets
 * here, unless it has an ErrorDocument: then ja4_post_read_request() corrects
 * it while handling the redirected request. */
static void ja4_insert_error_filter(request_rec *r)
{
    if (!r->main) {
        sync_request(r);
    }
}

/* ------------------------------------------------------------------------
 * Configuration
 */

static void *create_server_cfg(apr_pool_t *p, server_rec *s)
{
    ja4_server_cfg *cfg = apr_pcalloc(p, sizeof(*cfg));

    (void)s;
    cfg->engine = UNSET;
    cfg->export_raw = UNSET;
    cfg->export_cipher = UNSET;
    return cfg;
}

static void *merge_server_cfg(apr_pool_t *p, void *basev, void *addv)
{
    ja4_server_cfg *base = basev, *add = addv;
    ja4_server_cfg *cfg = apr_pcalloc(p, sizeof(*cfg));

    cfg->engine = add->engine != UNSET ? add->engine : base->engine;
    cfg->export_raw = add->export_raw != UNSET ? add->export_raw
                                               : base->export_raw;
    cfg->export_cipher = add->export_cipher != UNSET ? add->export_cipher
                                                     : base->export_cipher;
    cfg->prefix = add->prefix ? add->prefix : base->prefix;
    return cfg;
}

static const char *set_engine(cmd_parms *cmd, void *dummy, int flag)
{
    (void)dummy;
    server_cfg(cmd->server)->engine = flag;
    return NULL;
}

static const char *set_export_raw(cmd_parms *cmd, void *dummy, int flag)
{
    (void)dummy;
    server_cfg(cmd->server)->export_raw = flag;
    return NULL;
}

static const char *set_export_cipher(cmd_parms *cmd, void *dummy, int flag)
{
    (void)dummy;
    server_cfg(cmd->server)->export_cipher = flag;
    return NULL;
}

/* RAW_ARGS, because httpd refuses "" for directives that take one argument,
 * and a vhost needs it to drop an inherited prefix. */
static const char *set_prefix(cmd_parms *cmd, void *dummy, const char *args)
{
    const char *arg, *p;

    (void)dummy;
    if (!*args) {
        return apr_pstrcat(cmd->pool, cmd->cmd->name, " takes one argument",
                           NULL);
    }
    arg = ap_getword_conf(cmd->pool, &args);
    if (*args) {
        return apr_pstrcat(cmd->pool, cmd->cmd->name, " takes one argument",
                           NULL);
    }
    for (p = arg; *p; p++) {
        if (!(*p >= 'A' && *p <= 'Z') && !(*p >= 'a' && *p <= 'z')
            && !(*p >= '0' && *p <= '9') && *p != '_') {
            break;
        }
    }
    if (*p || p - arg > MAX_PREFIX_LEN) {
        return apr_psprintf(cmd->pool, "%s must be at most %d characters "
                            "from [A-Za-z0-9_]", cmd->cmd->name,
                            MAX_PREFIX_LEN);
    }
    /* CGI-type handlers turn request headers into HTTP_* variables, which would
     * let a client set ours. Table keys ignore case. */
    if (!ap_cstr_casecmpn(arg, "HTTP_", 5)) {
        return apr_psprintf(cmd->pool, "%s must not start with HTTP_, which is "
                            "reserved for request headers", cmd->cmd->name);
    }
    server_cfg(cmd->server)->prefix = arg;
    return NULL;
}

static const char *parse_size(cmd_parms *cmd, const char *arg, int min,
                              int max, apr_size_t *out)
{
    const char *err = ap_check_cmd_context(cmd, GLOBAL_ONLY);
    const char *p;
    int value = 0;

    if (err) {
        return err;
    }
    for (p = arg; *p >= '0' && *p <= '9' && value <= max; p++) {
        value = value * 10 + (*p - '0');
    }
    if (p == arg || *p || value < min || value > max) {
        return apr_psprintf(cmd->pool, "%s must be a number from %d to %d",
                            cmd->cmd->name, min, max);
    }
    *out = value;
    return NULL;
}

static const char *set_max_hello(cmd_parms *cmd, void *dummy, const char *arg)
{
    (void)dummy;
    return parse_size(cmd, arg, MIN_MAX_HELLO, MAX_MAX_HELLO,
                      &server_cfg(cmd->server)->max_hello);
}

static const char *set_max_raw(cmd_parms *cmd, void *dummy, const char *arg)
{
    (void)dummy;
    return parse_size(cmd, arg, MIN_MAX_RAW, MAX_MAX_RAW,
                      &server_cfg(cmd->server)->max_raw);
}

static const command_rec ja4_cmds[] = {
    AP_INIT_FLAG("JA4Engine", set_engine, NULL, RSRC_CONF,
                 "On to export the JA4 fingerprint of TLS clients"),
    AP_INIT_FLAG("JA4ExportRaw", set_export_raw, NULL, RSRC_CONF,
                 "On to export the raw fingerprint as well"),
    AP_INIT_FLAG("JA4ExportCipher", set_export_cipher, NULL, RSRC_CONF,
                 "On to export the negotiated cipher suite as well"),
    AP_INIT_RAW_ARGS("JA4VarPrefix", set_prefix, NULL, RSRC_CONF,
                     "Prefix of all variable and note names"),
    AP_INIT_TAKE1("JA4MaxHelloSize", set_max_hello, NULL, RSRC_CONF,
                  "Largest ClientHello to analyse, in bytes"),
    AP_INIT_TAKE1("JA4MaxRawSize", set_max_raw, NULL, RSRC_CONF,
                  "Largest raw fingerprint to export, in bytes"),
    { NULL, { NULL }, NULL, 0, RAW_ARGS, NULL }
};

/* Also runs for "configtest", unlike post_config. */
static int ja4_check_config(apr_pool_t *pconf, apr_pool_t *plog,
                            apr_pool_t *ptemp, server_rec *main_server)
{
    server_rec *s;

    (void)pconf;
    (void)plog;
    (void)ptemp;
    for (s = main_server; s; s = s->next) {
        if (server_cfg(s)->engine == 1
            && !ap_find_linked_module("mod_ssl.c")) {
            ap_log_error(APLOG_MARK, APLOG_EMERG, 0, s,
                         "JA4Engine is On, but mod_ssl is not loaded");
            return HTTP_INTERNAL_SERVER_ERROR;
        }
    }
    return OK;
}

static apr_status_t release_global(void *dummy)
{
    (void)dummy;
    if (ja4_global.ex_idx >= 0) {
        CRYPTO_free_ex_index(CRYPTO_EX_INDEX_SSL, ja4_global.ex_idx);
    }
    ja4_global.ex_idx = -1;
    ja4_global.capture = 0;
    return APR_SUCCESS;
}

static int ja4_post_config(apr_pool_t *pconf, apr_pool_t *plog,
                           apr_pool_t *ptemp, server_rec *main_server)
{
    ja4_server_cfg *cfg = server_cfg(main_server);
    server_rec *s;

    (void)plog;
    (void)ptemp;
    ja4_global.capture = 0;
    ja4_global.want_raw = 0;
    ja4_global.want_cipher = 0;
    ja4_global.max_hello = cfg->max_hello ? cfg->max_hello : DEFAULT_MAX_HELLO;
    ja4_global.max_raw = cfg->max_raw ? cfg->max_raw : DEFAULT_MAX_RAW;

    for (s = main_server; s; s = s->next) {
        cfg = server_cfg(s);
        cfg->engine = cfg->engine == 1;
        cfg->export_raw = cfg->export_raw == 1;
        cfg->export_cipher = cfg->export_cipher == 1;
        if (!cfg->prefix) {
            cfg->prefix = "";
        }
        if (cfg->engine) {
            ja4_global.capture = 1;
            ja4_global.want_raw |= cfg->export_raw;
            ja4_global.want_cipher |= cfg->export_cipher;
        }
    }
    if (ja4_global.capture && ja4_global.ex_idx < 0) {
        ja4_global.ex_idx = SSL_get_ex_new_index(0, NULL, NULL, NULL, NULL);
        if (ja4_global.ex_idx < 0) {
            ap_log_error(APLOG_MARK, APLOG_ERR, 0, main_server,
                         "JA4: no OpenSSL ex_data index; JA4_STATUS will be "
                         "\"missing\" on all connections");
            ERR_clear_error();
        }
    }
    apr_pool_cleanup_register(pconf, NULL, release_global,
                              apr_pool_cleanup_null);
    return OK;
}

static void register_hooks(apr_pool_t *p)
{
    static const char *const after_ssl[] = { "mod_ssl.c", NULL };
    static const char *const before_h2[] = { "mod_http2.c", NULL };

    (void)p;
    ap_hook_check_config(ja4_check_config, NULL, NULL, APR_HOOK_MIDDLE);
    ap_hook_post_config(ja4_post_config, NULL, NULL, APR_HOOK_MIDDLE);
    APR_OPTIONAL_HOOK(ssl, pre_handshake, ja4_pre_handshake, NULL, NULL,
                      APR_HOOK_MIDDLE);
    ap_hook_process_connection(ja4_process_connection, after_ssl, before_h2,
                               APR_HOOK_MIDDLE);
    ap_hook_pre_read_request(ja4_pre_read_request, NULL, NULL, JA4_HOOK_FIRST);
    ap_hook_post_read_request(ja4_post_read_request, NULL, NULL,
                              JA4_HOOK_FIRST);
    ap_hook_handler(ja4_handler, NULL, NULL, JA4_HOOK_FIRST);
    ap_hook_insert_error_filter(ja4_insert_error_filter, NULL, NULL,
                                JA4_HOOK_FIRST);
}

module AP_MODULE_DECLARE_DATA tls_ja4_module = {
    STANDARD20_MODULE_STUFF,
    NULL,                       /* per-directory config */
    NULL,
    create_server_cfg,
    merge_server_cfg,
    ja4_cmds,
    register_hooks,
#if defined(AP_MODULE_FLAG_NONE)
    AP_MODULE_FLAG_NONE
#endif
};

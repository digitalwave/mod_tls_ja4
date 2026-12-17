/*
 * Copyright 2026 Digitalwave Hungary Ltd.
 * Author: Ervin Hegedus <airween@digitalwave.hu>
 * SPDX-License-Identifier: Apache-2.0
 *
 * Test only, never install: shows the exported values, makes internal
 * redirects, and interferes with OpenSSL's message callback.
 */
#include "httpd.h"
#include "http_config.h"
#include "http_connection.h"
#include "http_core.h"
#include "http_protocol.h"
#include "http_request.h"
#include "http_ssl.h"
#include "apr_optional_hooks.h"
#include "apr_strings.h"

#include <openssl/ssl.h>
#include "mod_ssl.h"

APR_DECLARE_EXTERNAL_HOOK(ssl, SSL, int, pre_handshake,
                          (conn_rec *c, SSL *ssl, int is_proxy))

extern module AP_MODULE_DECLARE_DATA ja4_test_module;

typedef struct {
    const char *replace;
} test_cfg;

static test_cfg *cfg_of(server_rec *s)
{
    return ap_get_module_config(s->module_config, &ja4_test_module);
}

static int mode_is(conn_rec *c, const char *mode)
{
    const char *m = cfg_of(c->base_server)->replace;

    return m && !strcmp(m, mode);
}

static void other_callback(int write_p, int version, int type,
                           const void *buf, size_t len, SSL *ssl, void *arg)
{
    (void)write_p; (void)version; (void)type; (void)buf; (void)len;
    (void)ssl; (void)arg;
}

static int pre_handshake(conn_rec *c, SSL *ssl, int is_proxy)
{
    if (is_proxy) {
        return DECLINED;
    }
    if (mode_is(c, "before")) {
        SSL_set_msg_callback(ssl, other_callback);
    }
    else if (mode_is(c, "arg")) {
        SSL_set_msg_callback_arg(ssl, &ja4_test_module);
    }
    else if (mode_is(c, "forget")) {
        module *m = ap_find_linked_module("mod_tls_ja4.c");

        if (m) {
            ap_set_module_config(c->conn_config, m, NULL);
        }
    }
    ap_set_module_config(c->conn_config, &ja4_test_module, ssl);
    return DECLINED;
}

static int process_connection(conn_rec *c)
{
    SSL *ssl = ap_get_module_config(c->conn_config, &ja4_test_module);

    if (ssl && mode_is(c, "after")) {
        SSL_set_msg_callback(ssl, other_callback);
    }
    return DECLINED;
}

/* Only modules get here: mod_ssl's own %{SSL_CIPHER}x does not. */
static const char *ssl_var_lookup(apr_pool_t *p, server_rec *s, conn_rec *c,
                                  request_rec *r, const char *name)
{
    (void)p;
    (void)s;
    if (!c || strcmp(name, "SSL_CIPHER")) {
        return NULL;
    }
    if (c->master || (r && r->connection->master)) {
        return "lookup in the thread of an HTTP/2 stream";
    }
    if (r && mode_is(c, "gone")) {
        return "";              /* as if mod_ssl had freed its SSL object */
    }
    return NULL;
}

static void dump(request_rec *r, const char *kind, apr_table_t *t)
{
    const apr_array_header_t *arr = apr_table_elts(t);
    const apr_table_entry_t *e = (const apr_table_entry_t *)arr->elts;
    int i;

    for (i = 0; i < arr->nelts; i++) {
        /* HTTP_*: request headers, as CGI would see them */
        if (e[i].key && strstr(e[i].key, "JA4")
            && strncmp(e[i].key, "HTTP_", 5)) {
            ap_rprintf(r, "%s:%s=%s\n", kind, e[i].key, e[i].val);
        }
    }
}

static int handler(request_rec *r)
{
    if (!strcmp(r->handler, "ja4-redirect")) {
        int n = r->args ? atoi(r->args) : 0;

        ap_internal_redirect(n > 1 ? apr_psprintf(r->pool, "/redir?%d", n - 1)
                                   : "/dump", r);
        return OK;
    }
    if (strcmp(r->handler, "ja4-dump")) {
        return DECLINED;
    }
    ap_set_content_type(r, "text/plain");
    ap_rprintf(r, "start=%" APR_TIME_T_FMT "\n", apr_time_now());
    if (r->args && !strcmp(r->args, "sleep")) {
        apr_sleep(apr_time_from_msec(500));
    }
    ap_rprintf(r, "end=%" APR_TIME_T_FMT "\n", apr_time_now());
    ap_rprintf(r, "server=%s\n", r->server->server_hostname);
    dump(r, "env", r->subprocess_env);
    dump(r, "note", r->notes);
    return OK;
}

static void *create_cfg(apr_pool_t *p, server_rec *s)
{
    (void)s;
    return apr_pcalloc(p, sizeof(test_cfg));
}

static const char *set_replace(cmd_parms *cmd, void *dummy, const char *arg)
{
    (void)dummy;
    cfg_of(cmd->server)->replace = arg;
    return NULL;
}

static const command_rec cmds[] = {
    AP_INIT_TAKE1("JA4TestReplace", set_replace, NULL, RSRC_CONF,
                  "before, after, arg, forget or gone"),
    { NULL, { NULL }, NULL, 0, RAW_ARGS, NULL }
};

static void register_hooks(apr_pool_t *p)
{
    static const char *const after_ssl[] = { "mod_ssl.c", NULL };

    (void)p;
    APR_OPTIONAL_HOOK(ssl, pre_handshake, pre_handshake, NULL, NULL,
                      APR_HOOK_REALLY_LAST);
    ap_hook_process_connection(process_connection, after_ssl, NULL,
                               APR_HOOK_MIDDLE);
    ap_hook_ssl_var_lookup(ssl_var_lookup, NULL, NULL, APR_HOOK_REALLY_FIRST);
    ap_hook_handler(handler, NULL, NULL, APR_HOOK_MIDDLE);
}

module AP_MODULE_DECLARE_DATA ja4_test_module = {
    STANDARD20_MODULE_STUFF,
    NULL, NULL, create_cfg, NULL, cmds, register_hooks,
#if defined(AP_MODULE_FLAG_NONE)
    AP_MODULE_FLAG_NONE
#endif
};

/*
 * smb-pkg-store.elf - Safe, read-only PS5 SMB Package Store payload (FW 14.00+)
 *
 * License: GPL-3.0-or-later (linked against ps5-payload-sdk [GPL-3.0+] and
 *          libsmb2 [LGPL-2.1+]).
 *
 * Safety guarantees:
 *   - Pure user-mode ELF payload for elfldr / pldmgr (ps5-payload-sdk v0.50).
 *   - ZERO kernel patching, ZERO kernel memory access, ZERO system partition access.
 *   - ZERO filesystem writes on PS5 (optional read-only /data/smb-pkg-store/config.ini).
 *   - ZERO SMB write/modify/delete calls (libsmb2 O_RDONLY only).
 *   - ZERO hardcoded hostnames, shares, usernames, or passwords.
 *   - Strictly rejects path traversal (.., backslashes, colons, control chars).
 *   - Streams .pkg files via HTTP/1.1 Range (206 Partial Content) directly to the
 *     existing local pkg-manager (:9090), avoiding double disk usage on PS5.
 */

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include "smb2/smb2.h"
#include "smb2/libsmb2.h"
#include "store_ui.h"

#define STORE_VERSION "1.0.0"
#define CONFIG_PATH "/data/smb-pkg-store/config.ini"
#define HTTP_HDR_MAX 16384
#define HTTP_BODY_MAX 8192
#define STREAM_CHUNK_MAX (512U * 1024U)
#define MAX_LIST_ENTRIES 1024

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

typedef struct notify_request {
    char useless1[45];
    char message[3075];
} notify_request_t;

int sceKernelSendNotificationRequest(int, notify_request_t *, size_t, int);
int sceUserServiceInitialize(void *);
int sceUserServiceTerminate(void);
int sceSystemServiceLaunchWebBrowser(const char *uri, void *);

typedef struct {
    char host[128];
    int smb_port;
    char share[128];
    char subdir[256];
    char user[128];
    char pass[128];
    char domain[128];
    int listen_port;
    int pkgmgr_port;
    char stream_host[128];
    int auto_open_browser;
} store_cfg_t;

typedef struct {
    char *data;
    size_t len;
    size_t cap;
} strbuf_t;

typedef struct {
    char name[256];
    char path[512];
    char ext[16];
    uint64_t size;
    bool is_dir;
} dir_item_t;

static pthread_mutex_t g_cfg_mu = PTHREAD_MUTEX_INITIALIZER;
static store_cfg_t g_cfg;
static volatile sig_atomic_t g_stop = 0;
static volatile int g_listen_fd = -1;
static pthread_mutex_t g_stat_mu = PTHREAD_MUTEX_INITIALIZER;
static int g_active_streams = 0;

static void send_notify(const char *msg) {
    notify_request_t req;
    memset(&req, 0, sizeof(req));
    snprintf(req.message, sizeof(req.message), "%s", msg);
    sceKernelSendNotificationRequest(0, &req, sizeof(req), 0);
}

static void handle_sig(int sig) {
    (void)sig;
    g_stop = 1;
    int fd = g_listen_fd;
    if (fd >= 0) {
        shutdown(fd, SHUT_RDWR);
    }
}

static void cfg_defaults(store_cfg_t *c) {
    memset(c, 0, sizeof(*c));
    c->smb_port = 445;
    c->listen_port = 8888;
    c->pkgmgr_port = 9090;
    snprintf(c->stream_host, sizeof(c->stream_host), "127.0.0.1");
    c->auto_open_browser = 1;
}

static void trim_inplace(char *s) {
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r' || s[n - 1] == ' ' || s[n - 1] == '\t')) {
        s[--n] = '\0';
    }
    char *p = s;
    while (*p == ' ' || *p == '\t') p++;
    if (p != s) memmove(s, p, strlen(p) + 1);
    n = strlen(s);
    if (n >= 2 && ((s[0] == '"' && s[n - 1] == '"') || (s[0] == '\'' && s[n - 1] == '\''))) {
        s[n - 1] = '\0';
        memmove(s, s + 1, n - 1);
    }
}

static void copy_str(char *dst, size_t cap, const char *src) {
    if (cap == 0) return;
    snprintf(dst, cap, "%s", src ? src : "");
}

static bool sanitize_rel_path(const char *in, char *out, size_t cap) {
    if (!in || !out || cap == 0) return false;
    out[0] = '\0';
    size_t opos = 0;
    const char *p = in;

    while (*p == '/') p++;
    while (*p) {
        char seg[256];
        size_t slen = 0;
        while (*p && *p != '/') {
            unsigned char ch = (unsigned char)*p;
            if (ch < 0x20 || ch == '\\' || ch == ':') return false;
            if (slen + 1 >= sizeof(seg)) return false;
            seg[slen++] = (char)ch;
            p++;
        }
        seg[slen] = '\0';
        while (*p == '/') p++;
        if (slen == 0) continue;
        if (strcmp(seg, ".") == 0 || strcmp(seg, "..") == 0) return false;

        size_t need = (opos > 0 ? 1 : 0) + slen;
        if (opos + need + 1 > cap) return false;
        if (opos > 0) out[opos++] = '/';
        memcpy(out + opos, seg, slen);
        opos += slen;
        out[opos] = '\0';
    }
    return true;
}

static bool sanitize_host(const char *in) {
    if (!in || !*in) return false;
    for (const char *p = in; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (!(isalnum(c) || c == '.' || c == '-' || c == '_')) return false;
    }
    return true;
}

static bool sanitize_share(const char *in) {
    if (!in || !*in) return false;
    for (const char *p = in; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (c < 0x20 || c == '/' || c == '\\' || c == ':' || c == '?' || c == '#') return false;
    }
    return true;
}

static void cfg_load_readonly(store_cfg_t *c) {
    /* Strictly read-only: never creates or writes CONFIG_PATH. */
    FILE *fp = fopen(CONFIG_PATH, "r");
    if (!fp) return;
    char line[512];
    while (fgets(line, sizeof(line), fp)) {
        char *eq = strchr(line, '=');
        if (!eq) continue;
        char *start = line;
        while (*start == ' ' || *start == '\t') start++;
        if (*start == '#' || *start == ';' || *start == '[' || *start == '\0' || *start == '\n') continue;
        *eq = '\0';
        char *val = eq + 1;
        trim_inplace(start);
        trim_inplace(val);
        if (strcmp(start, "host") == 0 && sanitize_host(val)) copy_str(c->host, sizeof(c->host), val);
        else if (strcmp(start, "port") == 0) {
            int p = atoi(val);
            if (p > 0 && p <= 65535) c->smb_port = p;
        } else if (strcmp(start, "share") == 0 && sanitize_share(val)) copy_str(c->share, sizeof(c->share), val);
        else if (strcmp(start, "subdir") == 0 || strcmp(start, "path") == 0) {
            char clean[256];
            if (sanitize_rel_path(val, clean, sizeof(clean))) copy_str(c->subdir, sizeof(c->subdir), clean);
        } else if (strcmp(start, "user") == 0 || strcmp(start, "username") == 0) copy_str(c->user, sizeof(c->user), val);
        else if (strcmp(start, "pass") == 0 || strcmp(start, "password") == 0) copy_str(c->pass, sizeof(c->pass), val);
        else if (strcmp(start, "domain") == 0) copy_str(c->domain, sizeof(c->domain), val);
        else if (strcmp(start, "listen_port") == 0) {
            int p = atoi(val);
            if (p > 0 && p <= 65535) c->listen_port = p;
        } else if (strcmp(start, "pkgmgr_port") == 0) {
            int p = atoi(val);
            if (p > 0 && p <= 65535) c->pkgmgr_port = p;
        } else if (strcmp(start, "stream_host") == 0 && sanitize_host(val)) copy_str(c->stream_host, sizeof(c->stream_host), val);
        else if (strcmp(start, "auto_open_browser") == 0) c->auto_open_browser = atoi(val) ? 1 : 0;
    }
    fclose(fp);
}

static void cfg_snapshot(store_cfg_t *out) {
    pthread_mutex_lock(&g_cfg_mu);
    *out = g_cfg;
    pthread_mutex_unlock(&g_cfg_mu);
}

static bool sb_reserve(strbuf_t *sb, size_t extra) {
    if (sb->len + extra + 1 <= sb->cap) return true;
    size_t ncap = sb->cap ? sb->cap * 2 : 2048;
    while (ncap < sb->len + extra + 1) {
        if (ncap > (16U * 1024U * 1024U)) return false;
        ncap *= 2;
    }
    char *nd = realloc(sb->data, ncap);
    if (!nd) return false;
    sb->data = nd;
    sb->cap = ncap;
    return true;
}

static bool sb_append_mem(strbuf_t *sb, const char *s, size_t n) {
    if (!sb_reserve(sb, n)) return false;
    memcpy(sb->data + sb->len, s, n);
    sb->len += n;
    sb->data[sb->len] = '\0';
    return true;
}

static bool sb_append(strbuf_t *sb, const char *s) {
    return sb_append_mem(sb, s, strlen(s));
}

static bool sb_append_json_str(strbuf_t *sb, const char *s) {
    if (!sb_append(sb, "\"")) return false;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        char esc[8];
        switch (*p) {
            case '"':  if (!sb_append(sb, "\\\"")) return false; break;
            case '\\': if (!sb_append(sb, "\\\\")) return false; break;
            case '\b': if (!sb_append(sb, "\\b")) return false; break;
            case '\f': if (!sb_append(sb, "\\f")) return false; break;
            case '\n': if (!sb_append(sb, "\\n")) return false; break;
            case '\r': if (!sb_append(sb, "\\r")) return false; break;
            case '\t': if (!sb_append(sb, "\\t")) return false; break;
            default:
                if (*p < 0x20) {
                    snprintf(esc, sizeof(esc), "\\u%04x", *p);
                    if (!sb_append(sb, esc)) return false;
                } else {
                    if (!sb_append_mem(sb, (const char *)p, 1)) return false;
                }
                break;
        }
    }
    return sb_append(sb, "\"");
}

static void sb_free(strbuf_t *sb) {
    free(sb->data);
    sb->data = NULL;
    sb->len = 0;
    sb->cap = 0;
}

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool url_decode(const char *in, char *out, size_t cap, bool plus_as_space) {
    size_t op = 0;
    for (const char *p = in; *p; p++) {
        char ch;
        if (*p == '%') {
            int hi = hexval(p[1]);
            int lo = hi >= 0 ? hexval(p[2]) : -1;
            if (hi < 0 || lo < 0) return false;
            ch = (char)((hi << 4) | lo);
            if (ch == '\0') return false;
            p += 2;
        } else if (plus_as_space && *p == '+') {
            ch = ' ';
        } else {
            ch = *p;
        }
        if (op + 1 >= cap) return false;
        out[op++] = ch;
    }
    out[op] = '\0';
    return true;
}

static bool url_encode_path(const char *in, char *out, size_t cap) {
    static const char hex[] = "0123456789ABCDEF";
    size_t op = 0;
    for (const unsigned char *p = (const unsigned char *)in; *p; p++) {
        unsigned char c = *p;
        if (isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~' || c == '/') {
            if (op + 1 >= cap) return false;
            out[op++] = (char)c;
        } else {
            if (op + 3 >= cap) return false;
            out[op++] = '%';
            out[op++] = hex[(c >> 4) & 0xF];
            out[op++] = hex[c & 0xF];
        }
    }
    out[op] = '\0';
    return true;
}

static bool json_get_string(const char *json, const char *key, char *out, size_t cap) {
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(json, pat);
    if (!p) return false;
    p += strlen(pat);
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (*p != ':') return false;
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (*p != '"') return false;
    p++;
    size_t op = 0;
    while (*p && *p != '"') {
        char ch = *p++;
        if (ch == '\\') {
            char e = *p++;
            if (!e) return false;
            switch (e) {
                case '"': ch = '"'; break;
                case '\\': ch = '\\'; break;
                case '/': ch = '/'; break;
                case 'b': ch = '\b'; break;
                case 'f': ch = '\f'; break;
                case 'n': ch = '\n'; break;
                case 'r': ch = '\r'; break;
                case 't': ch = '\t'; break;
                case 'u': {
                    int h1 = hexval(p[0]), h2 = h1 >= 0 ? hexval(p[1]) : -1;
                    int h3 = h2 >= 0 ? hexval(p[2]) : -1, h4 = h3 >= 0 ? hexval(p[3]) : -1;
                    if (h1 < 0 || h2 < 0 || h3 < 0 || h4 < 0) return false;
                    unsigned int cp = (unsigned int)((h1 << 12) | (h2 << 8) | (h3 << 4) | h4);
                    p += 4;
                    if (cp == 0) return false;
                    if (cp < 0x80) {
                        ch = (char)cp;
                    } else if (cp < 0x800) {
                        if (op + 2 >= cap) return false;
                        out[op++] = (char)(0xC0 | (cp >> 6));
                        ch = (char)(0x80 | (cp & 0x3F));
                    } else {
                        if (op + 3 >= cap) return false;
                        out[op++] = (char)(0xE0 | (cp >> 12));
                        out[op++] = (char)(0x80 | ((cp >> 6) & 0x3F));
                        ch = (char)(0x80 | (cp & 0x3F));
                    }
                    break;
                }
                default: return false;
            }
        }
        if (op + 1 >= cap) return false;
        out[op++] = ch;
    }
    if (*p != '"') return false;
    out[op] = '\0';
    return true;
}

static bool json_get_int(const char *json, const char *key, int *out) {
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(json, pat);
    if (!p) return false;
    p += strlen(pat);
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (*p != ':') return false;
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (!(*p == '-' || isdigit((unsigned char)*p))) return false;
    *out = atoi(p);
    return true;
}

static bool send_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, p + sent, len - sent, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        sent += (size_t)n;
    }
    return true;
}

static void send_http_response(int fd, int status, const char *reason, const char *ctype,
                               const void *body, size_t body_len, bool send_body) {
    char hdr[512];
    int hlen = snprintf(hdr, sizeof(hdr),
        "HTTP/1.1 %d %s\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %zu\r\n"
        "Cache-Control: no-store\r\n"
        "Connection: close\r\n"
        "\r\n",
        status, reason, ctype, body_len);
    if (hlen > 0 && (size_t)hlen < sizeof(hdr)) {
        if (send_all(fd, hdr, (size_t)hlen) && send_body && body && body_len > 0) {
            send_all(fd, body, body_len);
        }
    }
}

static void send_json_error(int fd, int status, const char *reason, const char *msg) {
    strbuf_t sb = {0};
    sb_append(&sb, "{\"error\":");
    sb_append_json_str(&sb, msg ? msg : reason);
    sb_append(&sb, "}");
    send_http_response(fd, status, reason, "application/json; charset=utf-8", sb.data, sb.len, true);
    sb_free(&sb);
}

static const char *get_header(const char *hdrs, const char *name) {
    size_t nlen = strlen(name);
    const char *p = hdrs;
    while (*p) {
        const char *eol = strstr(p, "\r\n");
        if (!eol) eol = p + strlen(p);
        if ((size_t)(eol - p) > nlen && strncasecmp(p, name, nlen) == 0 && p[nlen] == ':') {
            p += nlen + 1;
            while (*p == ' ' || *p == '\t') p++;
            return p;
        }
        if (!*eol) break;
        p = eol + 2;
    }
    return NULL;
}

static bool get_query_param(const char *query, const char *key, char *out, size_t cap) {
    if (!query || !*query) return false;
    size_t klen = strlen(key);
    const char *p = query;
    while (*p) {
        const char *amp = strchr(p, '&');
        size_t seg_len = amp ? (size_t)(amp - p) : strlen(p);
        const char *eq = memchr(p, '=', seg_len);
        if (eq && (size_t)(eq - p) == klen && memcmp(p, key, klen) == 0) {
            size_t vlen = seg_len - klen - 1;
            char enc[1024];
            if (vlen >= sizeof(enc)) return false;
            memcpy(enc, eq + 1, vlen);
            enc[vlen] = '\0';
            return url_decode(enc, out, cap, true);
        }
        if (!amp) break;
        p = amp + 1;
    }
    return false;
}

static void extract_ext(const char *name, char *ext, size_t cap) {
    ext[0] = '\0';
    const char *dot = strrchr(name, '.');
    if (!dot || dot == name || dot[1] == '\0') return;
    size_t i = 0;
    for (const char *p = dot + 1; *p && i + 1 < cap; p++) {
        ext[i++] = (char)tolower((unsigned char)*p);
    }
    ext[i] = '\0';
}

static int cmp_items(const void *a, const void *b) {
    const dir_item_t *x = (const dir_item_t *)a;
    const dir_item_t *y = (const dir_item_t *)b;
    if (x->is_dir != y->is_dir) return x->is_dir ? -1 : 1;
    return strcasecmp(x->name, y->name);
}

static struct smb2_context *smb_connect_ro(const store_cfg_t *cfg, char *err, size_t err_cap) {
    if (!cfg->host[0] || !cfg->share[0]) {
        snprintf(err, err_cap, "SMB host or share is not configured");
        return NULL;
    }
    struct smb2_context *smb2 = smb2_init_context();
    if (!smb2) {
        snprintf(err, err_cap, "smb2_init_context failed");
        return NULL;
    }
    smb2_set_timeout(smb2, 15);
    smb2_set_security_mode(smb2, SMB2_NEGOTIATE_SIGNING_ENABLED);
    smb2_set_authentication(smb2, 1); /* SMB2_SEC_NTLMSSP */
    if (cfg->domain[0]) smb2_set_domain(smb2, cfg->domain);
    if (cfg->user[0]) smb2_set_user(smb2, cfg->user);
    if (cfg->pass[0]) smb2_set_password(smb2, cfg->pass);

    char server[160];
    if (cfg->smb_port > 0 && cfg->smb_port != 445) {
        snprintf(server, sizeof(server), "%s:%d", cfg->host, cfg->smb_port);
    } else {
        snprintf(server, sizeof(server), "%s", cfg->host);
    }

    if (smb2_connect_share(smb2, server, cfg->share, cfg->user[0] ? cfg->user : NULL) != 0) {
        snprintf(err, err_cap, "%s", smb2_get_error(smb2));
        smb2_destroy_context(smb2);
        return NULL;
    }
    return smb2;
}

static int tcp_connect_timeout(const char *host, int port, int timeout_sec) {
    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%d", port);
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port_str, &hints, &res) != 0 || !res) return -1;

    int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd >= 0) {
        int one = 1;
#ifdef SO_NOSIGPIPE
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
        struct timeval tv = { .tv_sec = timeout_sec, .tv_usec = 0 };
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        if (connect(fd, res->ai_addr, res->ai_addrlen) != 0) {
            close(fd);
            fd = -1;
        }
    }
    freeaddrinfo(res);
    return fd;
}

static bool pkgmgr_request(int port, const char *method, const char *path,
                           const char *body, size_t body_len,
                           int *out_status, strbuf_t *out_body) {
    int fd = tcp_connect_timeout("127.0.0.1", port, 5);
    if (fd < 0) return false;

    char hdr[1024];
    int hlen = snprintf(hdr, sizeof(hdr),
        "%s %s HTTP/1.1\r\n"
        "Host: 127.0.0.1:%d\r\n"
        "Content-Length: %zu\r\n"
        "Connection: close\r\n"
        "\r\n",
        method, path, port, body_len);
    if (hlen <= 0 || !send_all(fd, hdr, (size_t)hlen) ||
        (body_len > 0 && body && !send_all(fd, body, body_len))) {
        close(fd);
        return false;
    }

    strbuf_t raw = {0};
    char buf[4096];
    ssize_t n;
    while ((n = recv(fd, buf, sizeof(buf), 0)) > 0) {
        if (!sb_append_mem(&raw, buf, (size_t)n)) break;
        if (raw.len > 256 * 1024) break;
    }
    close(fd);

    if (raw.len == 0) {
        sb_free(&raw);
        return false;
    }
    int code = 0;
    if (sscanf(raw.data, "HTTP/%*d.%*d %d", &code) != 1) {
        sb_free(&raw);
        return false;
    }
    char *sep = strstr(raw.data, "\r\n\r\n");
    if (!sep) {
        sb_free(&raw);
        return false;
    }
    if (out_status) *out_status = code;
    if (out_body) sb_append_mem(out_body, sep + 4, raw.len - (size_t)((sep + 4) - raw.data));
    sb_free(&raw);
    return true;
}

static bool port_listening(int port) {
    int fd = tcp_connect_timeout("127.0.0.1", port, 1);
    if (fd < 0) return false;
    close(fd);
    return true;
}

static void handle_api_status(int fd) {
    store_cfg_t c;
    cfg_snapshot(&c);
    bool pm_ok = port_listening(c.pkgmgr_port);
    pthread_mutex_lock(&g_stat_mu);
    int streams = g_active_streams;
    pthread_mutex_unlock(&g_stat_mu);

    strbuf_t sb = {0};
    sb_append(&sb, "{\"version\":");
    sb_append_json_str(&sb, STORE_VERSION);
    sb_append(&sb, ",\"host\":");
    sb_append_json_str(&sb, c.host);
    char num[128];
    snprintf(num, sizeof(num), ",\"port\":%d", c.smb_port);
    sb_append(&sb, num);
    sb_append(&sb, ",\"share\":");
    sb_append_json_str(&sb, c.share);
    sb_append(&sb, ",\"subdir\":");
    sb_append_json_str(&sb, c.subdir);
    sb_append(&sb, ",\"user\":");
    sb_append_json_str(&sb, c.user);
    sb_append(&sb, ",\"stream_host\":");
    sb_append_json_str(&sb, c.stream_host);
    snprintf(num, sizeof(num),
             ",\"has_password\":%s,\"pkgmgr_port\":%d,\"pkgmgr_online\":%s,\"active_streams\":%d}",
             c.pass[0] ? "true" : "false",
             c.pkgmgr_port,
             pm_ok ? "true" : "false",
             streams);
    sb_append(&sb, num);
    send_http_response(fd, 200, "OK", "application/json; charset=utf-8", sb.data, sb.len, true);
    sb_free(&sb);
}

static void handle_api_config(int fd, const char *body) {
    store_cfg_t nc;
    cfg_snapshot(&nc);

    char tmp[256];
    int nval = 0;
    if (json_get_string(body, "host", tmp, sizeof(tmp)) && tmp[0]) {
        if (!sanitize_host(tmp)) { send_json_error(fd, 400, "Bad Request", "Invalid host"); return; }
        copy_str(nc.host, sizeof(nc.host), tmp);
    }
    if (json_get_int(body, "port", &nval)) {
        if (nval <= 0 || nval > 65535) { send_json_error(fd, 400, "Bad Request", "Invalid SMB port"); return; }
        nc.smb_port = nval;
    }
    if (json_get_string(body, "share", tmp, sizeof(tmp)) && tmp[0]) {
        if (!sanitize_share(tmp)) { send_json_error(fd, 400, "Bad Request", "Invalid share name"); return; }
        copy_str(nc.share, sizeof(nc.share), tmp);
    }
    if (json_get_string(body, "subdir", tmp, sizeof(tmp))) {
        char clean[256];
        if (!sanitize_rel_path(tmp, clean, sizeof(clean))) { send_json_error(fd, 400, "Bad Request", "Invalid subdir"); return; }
        copy_str(nc.subdir, sizeof(nc.subdir), clean);
    }
    if (json_get_string(body, "user", tmp, sizeof(tmp))) {
        copy_str(nc.user, sizeof(nc.user), tmp);
    }
    if (json_get_string(body, "pass", tmp, sizeof(tmp)) && tmp[0]) {
        /* RAM only - never written to disk */
        copy_str(nc.pass, sizeof(nc.pass), tmp);
    }
    if (json_get_string(body, "stream_host", tmp, sizeof(tmp)) && tmp[0]) {
        if (!sanitize_host(tmp)) { send_json_error(fd, 400, "Bad Request", "Invalid stream host"); return; }
        copy_str(nc.stream_host, sizeof(nc.stream_host), tmp);
    }
    if (json_get_int(body, "pkgmgr_port", &nval)) {
        if (nval <= 0 || nval > 65535) { send_json_error(fd, 400, "Bad Request", "Invalid pkg-manager port"); return; }
        nc.pkgmgr_port = nval;
    }

    pthread_mutex_lock(&g_cfg_mu);
    g_cfg = nc;
    pthread_mutex_unlock(&g_cfg_mu);
    send_http_response(fd, 200, "OK", "application/json; charset=utf-8", "{\"ok\":true}", 11, true);
}

static void handle_api_list(int fd, const char *query) {
    char raw_path[512] = "";
    char rel[512] = "";
    get_query_param(query, "path", raw_path, sizeof(raw_path));
    if (!sanitize_rel_path(raw_path, rel, sizeof(rel))) {
        send_json_error(fd, 400, "Bad Request", "Invalid path");
        return;
    }

    store_cfg_t c;
    cfg_snapshot(&c);
    char err[256] = "";
    struct smb2_context *smb2 = smb_connect_ro(&c, err, sizeof(err));
    if (!smb2) {
        send_json_error(fd, 502, "Bad Gateway", err[0] ? err : "SMB connect failed");
        return;
    }

    struct smb2dir *dir = smb2_opendir(smb2, rel);
    if (!dir) {
        snprintf(err, sizeof(err), "%s", smb2_get_error(smb2));
        smb2_disconnect_share(smb2);
        smb2_destroy_context(smb2);
        send_json_error(fd, 404, "Not Found", err[0] ? err : "Cannot open directory");
        return;
    }

    dir_item_t *items = calloc(MAX_LIST_ENTRIES, sizeof(dir_item_t));
    size_t count = 0;
    if (items) {
        struct smb2dirent *ent;
        while ((ent = smb2_readdir(smb2, dir)) != NULL && count < MAX_LIST_ENTRIES) {
            if (!ent->name || strcmp(ent->name, ".") == 0 || strcmp(ent->name, "..") == 0) continue;
            dir_item_t *it = &items[count];
            copy_str(it->name, sizeof(it->name), ent->name);
            if (rel[0]) snprintf(it->path, sizeof(it->path), "%s/%s", rel, ent->name);
            else snprintf(it->path, sizeof(it->path), "%s", ent->name);
            it->is_dir = (ent->st.smb2_type == SMB2_TYPE_DIRECTORY);
            it->size = ent->st.smb2_size;
            if (!it->is_dir) extract_ext(ent->name, it->ext, sizeof(it->ext));
            count++;
        }
        qsort(items, count, sizeof(dir_item_t), cmp_items);
    }

    smb2_closedir(smb2, dir);
    smb2_disconnect_share(smb2);
    smb2_destroy_context(smb2);

    if (!items) {
        send_json_error(fd, 500, "Internal Server Error", "Out of memory");
        return;
    }

    strbuf_t sb = {0};
    sb_append(&sb, "{\"path\":");
    sb_append_json_str(&sb, rel);
    sb_append(&sb, ",\"items\":[");
    for (size_t i = 0; i < count; i++) {
        if (i > 0) sb_append(&sb, ",");
        sb_append(&sb, "{\"name\":");
        sb_append_json_str(&sb, items[i].name);
        sb_append(&sb, ",\"path\":");
        sb_append_json_str(&sb, items[i].path);
        sb_append(&sb, ",\"ext\":");
        sb_append_json_str(&sb, items[i].ext);
        char meta[96];
        snprintf(meta, sizeof(meta), ",\"is_dir\":%s,\"size\":%llu}",
                 items[i].is_dir ? "true" : "false",
                 (unsigned long long)items[i].size);
        sb_append(&sb, meta);
    }
    sb_append(&sb, "]}");
    free(items);
    send_http_response(fd, 200, "OK", "application/json; charset=utf-8", sb.data, sb.len, true);
    sb_free(&sb);
}

static void handle_api_queue(int fd) {
    store_cfg_t c;
    cfg_snapshot(&c);
    int code = 0;
    strbuf_t body = {0};
    if (!pkgmgr_request(c.pkgmgr_port, "GET", "/state", NULL, 0, &code, &body)) {
        sb_free(&body);
        send_json_error(fd, 502, "Bad Gateway", "pkg-manager offline on loopback");
        return;
    }
    send_http_response(fd, code == 200 ? 200 : 502, code == 200 ? "OK" : "Bad Gateway",
                       "application/json; charset=utf-8", body.data, body.len, true);
    sb_free(&body);
}

static void handle_api_queue_action(int fd, const char *body) {
    char action[32] = "";
    int id = 0;
    if (!json_get_string(body, "action", action, sizeof(action))) {
        send_json_error(fd, 400, "Bad Request", "Missing action");
        return;
    }
    json_get_int(body, "id", &id);
    if (id < 0) id = 0;

    char path[64];
    if (strcmp(action, "clear") == 0 || strcmp(action, "toggle-delete") == 0) {
        snprintf(path, sizeof(path), "/%s", action);
    } else if (strcmp(action, "pause") == 0 || strcmp(action, "resume") == 0 ||
               strcmp(action, "retry") == 0 || strcmp(action, "cancel") == 0 ||
               strcmp(action, "remove") == 0) {
        if (id <= 0) { send_json_error(fd, 400, "Bad Request", "Missing id"); return; }
        snprintf(path, sizeof(path), "/%s?id=%d", action, id);
    } else {
        send_json_error(fd, 400, "Bad Request", "Unsupported action");
        return;
    }

    store_cfg_t c;
    cfg_snapshot(&c);
    int code = 0;
    strbuf_t resp = {0};
    if (!pkgmgr_request(c.pkgmgr_port, "POST", path, "", 0, &code, &resp)) {
        sb_free(&resp);
        send_json_error(fd, 502, "Bad Gateway", "pkg-manager unreachable");
        return;
    }
    send_http_response(fd, code, code < 400 ? "OK" : "Bad Gateway",
                       "application/json; charset=utf-8", resp.data, resp.len, true);
    sb_free(&resp);
}

static void handle_api_install(int fd, const char *body) {
    char raw_path[512] = "";
    char rel[512] = "";
    if (!json_get_string(body, "path", raw_path, sizeof(raw_path)) ||
        !sanitize_rel_path(raw_path, rel, sizeof(rel)) || !rel[0]) {
        send_json_error(fd, 400, "Bad Request", "Invalid package path");
        return;
    }
    char ext[16];
    extract_ext(rel, ext, sizeof(ext));
    if (strcmp(ext, "pkg") != 0) {
        send_json_error(fd, 400, "Bad Request", "Only .pkg files can be queued");
        return;
    }

    store_cfg_t c;
    cfg_snapshot(&c);
    char err[256] = "";
    struct smb2_context *smb2 = smb_connect_ro(&c, err, sizeof(err));
    if (!smb2) {
        send_json_error(fd, 502, "Bad Gateway", err[0] ? err : "SMB connect failed");
        return;
    }
    struct smb2_stat_64 st;
    int rc = smb2_stat(smb2, rel, &st);
    if (rc != 0) snprintf(err, sizeof(err), "%s", smb2_get_error(smb2));
    smb2_disconnect_share(smb2);
    smb2_destroy_context(smb2);
    if (rc != 0 || st.smb2_type != SMB2_TYPE_FILE) {
        send_json_error(fd, 404, "Not Found", rc != 0 ? err : "Path is not a file");
        return;
    }

    char enc[1600];
    if (!url_encode_path(rel, enc, sizeof(enc))) {
        send_json_error(fd, 400, "Bad Request", "Path too long");
        return;
    }
    char stream_url[1900];
    snprintf(stream_url, sizeof(stream_url), "http://%s:%d/stream/%s",
             c.stream_host, c.listen_port, enc);

    int code = 0;
    strbuf_t resp = {0};
    if (!pkgmgr_request(c.pkgmgr_port, "POST", "/add", stream_url, strlen(stream_url), &code, &resp)) {
        sb_free(&resp);
        send_json_error(fd, 502, "Bad Gateway", "pkg-manager unreachable");
        return;
    }
    send_http_response(fd, code, code < 400 ? "OK" : "Bad Gateway",
                       "application/json; charset=utf-8", resp.data, resp.len, true);
    sb_free(&resp);
}

static bool parse_range_header(const char *rng, uint64_t size, uint64_t *out_start, uint64_t *out_end, bool *out_partial) {
    *out_start = 0;
    *out_end = size > 0 ? size - 1 : 0;
    *out_partial = false;
    if (!rng) return true;
    if (strncasecmp(rng, "bytes=", 6) != 0) return false;
    const char *p = rng + 6;
    while (*p == ' ') p++;
    if (strchr(p, ',')) return false;

    if (*p == '-') {
        p++;
        if (!isdigit((unsigned char)*p)) return false;
        uint64_t suffix = strtoull(p, NULL, 10);
        if (suffix == 0 || size == 0) return false;
        *out_start = suffix >= size ? 0 : size - suffix;
        *out_end = size - 1;
        *out_partial = true;
        return true;
    }
    if (!isdigit((unsigned char)*p)) return false;
    char *dash = NULL;
    uint64_t start = strtoull(p, &dash, 10);
    if (!dash || *dash != '-') return false;
    const char *ep = dash + 1;
    uint64_t end;
    if (*ep == '\0' || *ep == '\r' || *ep == '\n' || *ep == ' ') {
        end = size > 0 ? size - 1 : 0;
    } else if (isdigit((unsigned char)*ep)) {
        end = strtoull(ep, NULL, 10);
    } else {
        return false;
    }
    if (size == 0 || start >= size || end < start) return false;
    if (end >= size) end = size - 1;
    *out_start = start;
    *out_end = end;
    *out_partial = true;
    return true;
}

static void handle_stream(int fd, const char *raw_rel, const char *hdrs, bool send_body) {
    char dec[1024];
    char rel[512];
    if (!url_decode(raw_rel, dec, sizeof(dec), false) ||
        !sanitize_rel_path(dec, rel, sizeof(rel)) || !rel[0]) {
        send_json_error(fd, 400, "Bad Request", "Invalid stream path");
        return;
    }

    store_cfg_t c;
    cfg_snapshot(&c);
    char err[256] = "";
    struct smb2_context *smb2 = smb_connect_ro(&c, err, sizeof(err));
    if (!smb2) {
        send_json_error(fd, 502, "Bad Gateway", err[0] ? err : "SMB connect failed");
        return;
    }

    struct smb2fh *fh = smb2_open(smb2, rel, O_RDONLY);
    if (!fh) {
        snprintf(err, sizeof(err), "%s", smb2_get_error(smb2));
        smb2_disconnect_share(smb2);
        smb2_destroy_context(smb2);
        send_json_error(fd, 404, "Not Found", err[0] ? err : "File not found");
        return;
    }

    struct smb2_stat_64 st;
    if (smb2_fstat(smb2, fh, &st) != 0 || st.smb2_type != SMB2_TYPE_FILE) {
        smb2_close(smb2, fh);
        smb2_disconnect_share(smb2);
        smb2_destroy_context(smb2);
        send_json_error(fd, 404, "Not Found", "Not a regular file");
        return;
    }

    uint64_t size = st.smb2_size;
    uint64_t start = 0, end = size > 0 ? size - 1 : 0;
    bool partial = false;
    const char *rng = get_header(hdrs, "Range");
    if (rng) {
        char rbuf[128];
        size_t rlen = 0;
        while (rng[rlen] && rng[rlen] != '\r' && rng[rlen] != '\n' && rlen + 1 < sizeof(rbuf)) {
            rbuf[rlen] = rng[rlen];
            rlen++;
        }
        rbuf[rlen] = '\0';
        if (!parse_range_header(rbuf, size, &start, &end, &partial)) {
            char hdr416[256];
            int hl = snprintf(hdr416, sizeof(hdr416),
                "HTTP/1.1 416 Range Not Satisfiable\r\n"
                "Content-Range: bytes */%llu\r\n"
                "Content-Length: 0\r\n"
                "Connection: close\r\n\r\n",
                (unsigned long long)size);
            if (hl > 0) send_all(fd, hdr416, (size_t)hl);
            smb2_close(smb2, fh);
            smb2_disconnect_share(smb2);
            smb2_destroy_context(smb2);
            return;
        }
    }

    uint64_t length = (size == 0) ? 0 : (end - start + 1);
    char resp_hdr[512];
    int hlen;
    if (partial) {
        hlen = snprintf(resp_hdr, sizeof(resp_hdr),
            "HTTP/1.1 206 Partial Content\r\n"
            "Content-Type: application/octet-stream\r\n"
            "Accept-Ranges: bytes\r\n"
            "Content-Range: bytes %llu-%llu/%llu\r\n"
            "Content-Length: %llu\r\n"
            "Connection: close\r\n\r\n",
            (unsigned long long)start,
            (unsigned long long)end,
            (unsigned long long)size,
            (unsigned long long)length);
    } else {
        hlen = snprintf(resp_hdr, sizeof(resp_hdr),
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: application/octet-stream\r\n"
            "Accept-Ranges: bytes\r\n"
            "Content-Length: %llu\r\n"
            "Connection: close\r\n\r\n",
            (unsigned long long)length);
    }

    if (hlen > 0 && send_all(fd, resp_hdr, (size_t)hlen) && send_body && length > 0) {
        pthread_mutex_lock(&g_stat_mu);
        g_active_streams++;
        pthread_mutex_unlock(&g_stat_mu);

        uint32_t max_read = smb2_get_max_read_size(smb2);
        uint32_t chunk = (max_read > 0 && max_read < STREAM_CHUNK_MAX) ? max_read : STREAM_CHUNK_MAX;
        uint8_t *buf = malloc(chunk);
        if (buf) {
            uint64_t offset = start;
            uint64_t rem = length;
            while (rem > 0 && !g_stop) {
                uint32_t want = rem > chunk ? chunk : (uint32_t)rem;
                int got = smb2_pread(smb2, fh, buf, want, offset);
                if (got == -EAGAIN) continue;
                if (got <= 0) break;
                if (!send_all(fd, buf, (size_t)got)) break;
                offset += (uint64_t)got;
                rem -= (uint64_t)got;
            }
            free(buf);
        }

        pthread_mutex_lock(&g_stat_mu);
        g_active_streams--;
        pthread_mutex_unlock(&g_stat_mu);
    }

    smb2_close(smb2, fh);
    smb2_disconnect_share(smb2);
    smb2_destroy_context(smb2);
}

static void *client_thread(void *arg) {
    int fd = (int)(intptr_t)arg;
    int one = 1;
#ifdef SO_NOSIGPIPE
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    struct timeval tv = { .tv_sec = 30, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    char *hdr = malloc(HTTP_HDR_MAX + 1);
    if (!hdr) { close(fd); return NULL; }
    size_t total = 0;
    char *hdr_end = NULL;
    while (total < HTTP_HDR_MAX) {
        ssize_t n = recv(fd, hdr + total, HTTP_HDR_MAX - total, 0);
        if (n <= 0) break;
        total += (size_t)n;
        hdr[total] = '\0';
        hdr_end = strstr(hdr, "\r\n\r\n");
        if (hdr_end) break;
    }
    if (!hdr_end) {
        free(hdr);
        close(fd);
        return NULL;
    }

    char method[16] = "", target[1800] = "";
    if (sscanf(hdr, "%15s %1799s", method, target) != 2) {
        send_json_error(fd, 400, "Bad Request", "Malformed request");
        free(hdr);
        close(fd);
        return NULL;
    }

    size_t content_len = 0;
    const char *cl = get_header(hdr, "Content-Length");
    if (cl) {
        unsigned long v = strtoul(cl, NULL, 10);
        if (v > HTTP_BODY_MAX) {
            send_json_error(fd, 413, "Payload Too Large", "Body too large");
            free(hdr);
            close(fd);
            return NULL;
        }
        content_len = (size_t)v;
    }

    char body[HTTP_BODY_MAX + 1];
    size_t body_got = total - (size_t)((hdr_end + 4) - hdr);
    if (body_got > content_len) body_got = content_len;
    if (body_got > 0) memcpy(body, hdr_end + 4, body_got);
    while (body_got < content_len) {
        ssize_t n = recv(fd, body + body_got, content_len - body_got, 0);
        if (n <= 0) break;
        body_got += (size_t)n;
    }
    body[body_got] = '\0';

    char path_only[1800];
    const char *qmark = strchr(target, '?');
    const char *query = qmark ? qmark + 1 : "";
    if (qmark) {
        size_t plen = (size_t)(qmark - target);
        memcpy(path_only, target, plen);
        path_only[plen] = '\0';
    } else {
        copy_str(path_only, sizeof(path_only), target);
    }

    bool is_head = (strcmp(method, "HEAD") == 0);
    bool is_get = (strcmp(method, "GET") == 0);
    bool is_post = (strcmp(method, "POST") == 0);

    if ((is_get || is_head) && (strcmp(path_only, "/") == 0 || strcmp(path_only, "/index.html") == 0)) {
        send_http_response(fd, 200, "OK", "text/html; charset=utf-8",
                           STORE_UI_HTML, STORE_UI_HTML_LEN, !is_head);
    } else if (is_get && strcmp(path_only, "/api/status") == 0) {
        handle_api_status(fd);
    } else if (is_get && strcmp(path_only, "/api/list") == 0) {
        handle_api_list(fd, query);
    } else if (is_get && strcmp(path_only, "/api/queue") == 0) {
        handle_api_queue(fd);
    } else if (is_post && strcmp(path_only, "/api/config") == 0) {
        handle_api_config(fd, body);
    } else if (is_post && strcmp(path_only, "/api/install") == 0) {
        handle_api_install(fd, body);
    } else if (is_post && strcmp(path_only, "/api/queue-action") == 0) {
        handle_api_queue_action(fd, body);
    } else if (is_post && strcmp(path_only, "/api/shutdown") == 0) {
        send_http_response(fd, 200, "OK", "application/json; charset=utf-8", "{\"stopping\":true}", 17, true);
        g_stop = 1;
        int lfd = g_listen_fd;
        if (lfd >= 0) shutdown(lfd, SHUT_RDWR);
    } else if ((is_get || is_head) && strncmp(path_only, "/stream/", 8) == 0) {
        handle_stream(fd, path_only + 8, hdr, !is_head);
    } else if (is_get && strcmp(path_only, "/favicon.ico") == 0) {
        send_http_response(fd, 204, "No Content", "image/x-icon", "", 0, false);
    } else {
        send_json_error(fd, 404, "Not Found", "Unknown endpoint");
    }

    free(hdr);
    close(fd);
    return NULL;
}

static void maybe_open_browser(int port) {
    int uinit = sceUserServiceInitialize(0);
    if (uinit == 0 || (unsigned int)uinit == 0x80960003U) {
        char url[64];
        snprintf(url, sizeof(url), "http://127.0.0.1:%d/", port);
        sceSystemServiceLaunchWebBrowser(url, 0);
        if (uinit == 0) sceUserServiceTerminate();
    }
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    signal(SIGINT, handle_sig);
    signal(SIGTERM, handle_sig);

    cfg_defaults(&g_cfg);
    cfg_load_readonly(&g_cfg);

    if (port_listening(g_cfg.listen_port)) {
        char msg[128];
        snprintf(msg, sizeof(msg), "SMB PKG Store is already running on :%d", g_cfg.listen_port);
        send_notify(msg);
        if (g_cfg.auto_open_browser) maybe_open_browser(g_cfg.listen_port);
        return 0;
    }

    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) {
        send_notify("SMB PKG Store: socket() failed");
        return 1;
    }

    int one = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)g_cfg.listen_port);
    addr.sin_addr.s_addr = htonl(INADDR_ANY);

    if (bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(lfd, 32) != 0) {
        send_notify("SMB PKG Store: failed to bind port");
        close(lfd);
        return 1;
    }
    g_listen_fd = lfd;

    char start_msg[192];
    if (g_cfg.host[0] && g_cfg.share[0]) {
        snprintf(start_msg, sizeof(start_msg),
                 "SMB PKG Store v%s ready on :%d (smb://%s/%s)",
                 STORE_VERSION, g_cfg.listen_port, g_cfg.host, g_cfg.share);
    } else {
        snprintf(start_msg, sizeof(start_msg),
                 "SMB PKG Store v%s ready on :%d — open Settings",
                 STORE_VERSION, g_cfg.listen_port);
    }
    printf("%s\n", start_msg);
    send_notify(start_msg);

    if (g_cfg.auto_open_browser) {
        maybe_open_browser(g_cfg.listen_port);
    }

    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&attr, 512 * 1024);

    while (!g_stop) {
        struct sockaddr_in caddr;
        socklen_t clen = sizeof(caddr);
        int cfd = accept(lfd, (struct sockaddr *)&caddr, &clen);
        if (cfd < 0) {
            if (g_stop) break;
            if (errno == EINTR) continue;
            usleep(10000);
            continue;
        }
        pthread_t th;
        if (pthread_create(&th, &attr, client_thread, (void *)(intptr_t)cfd) != 0) {
            close(cfd);
        }
    }

    pthread_attr_destroy(&attr);
    g_listen_fd = -1;
    close(lfd);
    send_notify("SMB PKG Store stopped");
    return 0;
}

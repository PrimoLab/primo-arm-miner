/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 PrimoLab (primolab.dev)
 * Part of Primo ARM Miner. Additional terms under section 7 of the GNU GPL
 * version 3 apply to this file: see the NOTICE file.
 */
#include <errno.h>
#include <limits.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#include <curl/curl.h>

#include <arpa/inet.h>

#include "dev_fee.h"
#include "dns_fallback.h"
#include "miner.h"
#include "stratum_internal.h"

#define socket_blocks() (errno == EAGAIN || errno == EWOULDBLOCK)
#define RBUFSIZE 2048
#define RECVSIZE (RBUFSIZE - 4)
#define STRATUM_MAX_LINE_BYTES (256 * 1024)

/* Upper bound on one connect attempt (TCP + TLS handshake), whatever the
 * network timeout. The connect used to inherit -T/--timeout, the ccminer
 * default of 300 s that is really a socket READ timeout, so a pool host that
 * drops packets (firewalled port, dead route) held each attempt for 5 minutes
 * before retry or failover. A live pool answers a connect in well under a
 * second; 30 s matches the subscribe and login reply deadlines. A smaller
 * configured timeout still wins. */
#define STRATUM_CONNECT_TIMEOUT_MAX 30

static long stratum_connect_timeout(const struct stratum_ctx *sctx)
{
    int timeout = miner_get_pool_timeout(sctx->pooln);

    if (timeout > STRATUM_CONNECT_TIMEOUT_MAX)
        timeout = STRATUM_CONNECT_TIMEOUT_MAX;
    /* The dev slot's connect is also bounded by the slice. */
    return (long)devfee_clamp_setup_timeout(sctx->pooln, timeout);
}

static int stratum_poll_socket(curl_socket_t sock, short events, int timeout_ms, short *revents_out)
{
    struct pollfd pfd;
    int ready;

    if (revents_out)
        *revents_out = 0;
    if (sock == CURL_SOCKET_BAD || sock < 0)
        return -1;

    memset(&pfd, 0, sizeof(pfd));
    pfd.fd = (int)sock;
    pfd.events = events;

    while (1) {
        ready = poll(&pfd, 1, timeout_ms);
        if (ready < 0 && errno == EINTR)
            continue;
        if (revents_out)
            *revents_out = pfd.revents;
        return ready;
    }
}

#if LIBCURL_VERSION_NUM >= 0x070f06
static int sockopt_keepalive_cb(void *userdata, curl_socket_t fd, curlsocktype purpose)
{
    (void)userdata;
    (void)purpose;
    int enabled = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &enabled, sizeof(enabled)) != 0)
        return 1;
#ifdef __linux__
    int probes = 3;
    int interval = 50;
    if (setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &probes, sizeof(probes)) != 0 ||
        setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &interval, sizeof(interval)) != 0 ||
        setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &interval, sizeof(interval)) != 0)
        return 1;
#endif
    return 0;
}
#endif

/* One line's send gets STRATUM_SEND_DEADLINE_MS in total, not per stall: a
 * peer draining a byte now and then must not hold stratum_sock_lock (and
 * every miner thread submitting behind it) indefinitely. */
#define STRATUM_SEND_DEADLINE_MS 30000

static int stratum_send_ms_left(const struct timespec *start)
{
    struct timespec now;
    long elapsed;

    clock_gettime(CLOCK_MONOTONIC, &now);
    elapsed = (now.tv_sec - start->tv_sec) * 1000L + (now.tv_nsec - start->tv_nsec) / 1000000L;
    return elapsed >= STRATUM_SEND_DEADLINE_MS ? 0 : (int)(STRATUM_SEND_DEADLINE_MS - elapsed);
}

/* TLS variant of send_line: the payload must go through the TLS record
 * layer, so it is written with curl_easy_send on the CONNECT_ONLY handle
 * (non-blocking; CURLE_AGAIN -> wait for socket writability and retry).
 * Called with stratum_sock_lock held, like send_line — for TLS that lock is
 * load-bearing beyond the socket: the TLS session state is NOT full-duplex
 * thread-safe, so the receive path takes the same lock around its (equally
 * non-blocking) curl_easy_recv calls. */
static bool send_line_tls(struct stratum_ctx *sctx, const char *s, size_t *sent_out)
{
    /* One heap line with the trailing newline: curl_easy_send has no iovec
     * form, and two separate sends would double the record overhead. */
    size_t len = strlen(s);
    char *line = (char *)malloc(len + 2);
    size_t sent = 0;
    struct timespec start;

    *sent_out = 0;
    if (!line)
        return false;
    clock_gettime(CLOCK_MONOTONIC, &start);
    memcpy(line, s, len);
    line[len] = '\n';
    line[len + 1] = '\0';

    while (sent < len + 1) {
        size_t n = 0;
        CURLcode rc;
        short revents = 0;

        if (!sctx->curl || sctx->sock == CURL_SOCKET_BAD) {
            *sent_out = sent;
            free(line);
            return false;
        }
        rc = curl_easy_send(sctx->curl, line + sent, len + 1 - sent, &n);
        if (rc == CURLE_OK) {
            sent += n;
            continue;
        }
        if (rc != CURLE_AGAIN) {
            if (opt_debug)
                applog(LOG_DEBUG, "send_line_tls: curl_easy_send failed (%d)", (int)rc);
            *sent_out = sent;
            free(line);
            return false;
        }
        int ms_left = stratum_send_ms_left(&start);
        if (ms_left <= 0 ||
            stratum_poll_socket(sctx->sock, POLLOUT, ms_left, &revents) <= 0 ||
            (revents & (POLLERR | POLLHUP | POLLNVAL))) {
            if (opt_debug)
                applog(LOG_DEBUG, "send_line_tls: socket not writable");
            *sent_out = sent;
            free(line);
            return false;
        }
    }

    free(line);
    return true;
}

static bool send_line(curl_socket_t sock, const char *s, size_t *sent_out)
{
    size_t len;
    size_t total_len;
    size_t sent = 0;
    static const char newline = '\n';
    int send_flags = 0;

#ifdef MSG_NOSIGNAL
    send_flags |= MSG_NOSIGNAL;
#endif

    *sent_out = 0;
    if (!s)
        return false;
    if (sock == CURL_SOCKET_BAD) {
        if (opt_debug)
            applog(LOG_DEBUG, "send_line: invalid socket");
        return false;
    }

    len = strlen(s);
    total_len = len + 1;
    struct timespec start;
    clock_gettime(CLOCK_MONOTONIC, &start);

    while (sent < total_len) {
        struct iovec iov[2];
        struct msghdr msg;
        int iovcnt = 0;
        ssize_t n;
        size_t payload_sent = sent < len ? sent : len;
        size_t newline_sent = sent > len ? sent - len : 0;
        short revents = 0;

        if (payload_sent < len) {
            iov[iovcnt].iov_base = (void *)(s + payload_sent);
            iov[iovcnt].iov_len = len - payload_sent;
            iovcnt++;
        }
        if (newline_sent == 0) {
            iov[iovcnt].iov_base = (void *)&newline;
            iov[iovcnt].iov_len = 1;
            iovcnt++;
        }

        memset(&msg, 0, sizeof(msg));
        msg.msg_iov = iov;
        msg.msg_iovlen = (size_t)iovcnt;

        int ms_left = stratum_send_ms_left(&start);
        int sel_ret = ms_left > 0 ? stratum_poll_socket(sock, POLLOUT, ms_left, &revents) : 0;
        if (sel_ret < 0) {
            if (opt_debug)
                applog(LOG_DEBUG, "send_line: poll error, errno=%d (%s)", errno, strerror(errno));
            { *sent_out = sent; return false; }
        }
        if (sel_ret == 0) {
            if (opt_debug)
                applog(LOG_DEBUG, "send_line: poll timeout (socket not ready)");
            { *sent_out = sent; return false; }
        }
        if (revents & (POLLERR | POLLHUP | POLLNVAL)) {
            int sock_error = 0;
            socklen_t err_len = sizeof(sock_error);
            getsockopt(sock, SOL_SOCKET, SO_ERROR, &sock_error, &err_len);
            if (opt_debug)
                applog(LOG_DEBUG, "send_line: socket error %d (revents=0x%x)", sock_error, revents);
            { *sent_out = sent; return false; }
        }
        if (!(revents & POLLOUT)) {
            if (opt_debug)
                applog(LOG_DEBUG, "send_line: socket not writable");
            { *sent_out = sent; return false; }
        }

        n = sendmsg(sock, &msg, send_flags);
        if (n < 0) {
            if (opt_debug)
                applog(LOG_DEBUG, "send_line: sendmsg() failed, errno=%d (%s)", errno, strerror(errno));
            if (!socket_blocks())
                { *sent_out = sent; return false; }
            n = 0;
        }
        sent += (size_t)n;
    }

    return true;
}

static bool stratum_send_line_locked(struct stratum_ctx *sctx, const char *s, bool share);

/* A share's send: like stratum_send_line, but the work generation it was
 * found under is checked again under stratum_sock_lock. submit_ready_share
 * checks it first, then builds the request; a worker descheduled in between
 * could otherwise meet a reconnect and send the OLD session's share on the
 * NEW socket. The service thread's stratum_disconnect closes the socket and
 * then bumps the generation, and only after that does its next connect
 * start, with stratum_prepare_transport_locked under this lock (libcurl
 * sets the new socket later, outside it). So while a sender holds this lock
 * with the generation unchanged, no new connect has begun: it sends on the
 * session the share was found in, or on a closed socket and fails. */
enum stratum_send_result stratum_send_share_line(struct stratum_ctx *sctx, const char *s,
                                                 uint32_t restart_generation)
{
    bool ret;

    pthread_mutex_lock(&stratum_sock_lock);
    if (miner_work_restart_requested(restart_generation)) {
        pthread_mutex_unlock(&stratum_sock_lock);
        return STRATUM_SEND_STALE;
    }
    if (opt_protocol)
        applog(LOG_INFO, "> %s", s);
    ret = stratum_send_line_locked(sctx, s, true);
    pthread_mutex_unlock(&stratum_sock_lock);
    if (ret)
        __atomic_store_n(&sctx->last_send_at, stratum_monotonic_seconds(), __ATOMIC_RELEASE);

    return ret ? STRATUM_SEND_OK : STRATUM_SEND_FAILED;
}

/* A send that stopped part-way (the 30 s writability deadline, an error
 * after some bytes) leaves half a line on the stream: whatever is sent next
 * would be glued to it. End the session instead (the service thread then
 * reconnects at once). Caller holds stratum_sock_lock. */
static void stratum_end_torn_session_locked(struct stratum_ctx *sctx, size_t sent)
{
    if (__atomic_exchange_n(&sctx->reconnect_requested, 1, __ATOMIC_ACQ_REL) == 0)
        applog(LOG_WARNING, "Stratum send stopped after %zu bytes of a line; reconnecting", sent);
    if (sctx->sock != CURL_SOCKET_BAD)
        shutdown(sctx->sock, SHUT_RDWR);
}

static bool stratum_send_line_locked(struct stratum_ctx *sctx, const char *s, bool share)
{
    size_t sent = 0;
    bool ret;

#ifdef PRIMO_TEST_HOOKS
    /* PRIMO_TEST_TORN_SEND=<n>: the n-th share send (plain TCP) stops after
     * half its bytes and fails, as a send that hits its writability deadline
     * part-way does. */
    static int torn_count = 0;
    const char *torn_env = getenv("PRIMO_TEST_TORN_SEND");
    if (share && torn_env && !sctx->use_tls && sctx->sock != CURL_SOCKET_BAD &&
        ++torn_count == atoi(torn_env)) {
        ssize_t n = send(sctx->sock, s, strlen(s) / 2, MSG_NOSIGNAL);
        applog(LOG_WARNING, "TEST HOOK: share send torn after %zd bytes", n);
        sent = n > 0 ? (size_t)n : 0;
        ret = false;
    } else
#endif
    ret = sctx->use_tls ? send_line_tls(sctx, s, &sent) : send_line(sctx->sock, s, &sent);
    (void)share;

    if (!ret && sent > 0)
        stratum_end_torn_session_locked(sctx, sent);
    return ret;
}

bool stratum_send_line(struct stratum_ctx *sctx, const char *s)
{
    bool ret;

    if (opt_protocol)
        applog(LOG_INFO, "> %s", s);

    pthread_mutex_lock(&stratum_sock_lock);
    ret = stratum_send_line_locked(sctx, s, false);
    pthread_mutex_unlock(&stratum_sock_lock);
    if (ret)
        __atomic_store_n(&sctx->last_send_at, stratum_monotonic_seconds(), __ATOMIC_RELEASE);

    return ret;
}

bool stratum_socket_full(curl_socket_t sock, int timeout)
{
    if (sock == CURL_SOCKET_BAD || sock < 0)
        return false;
    time_t deadline = stratum_monotonic_seconds() + (timeout > 0 ? timeout : 0);
    struct pollfd descriptor = {};
    descriptor.fd = (int)sock;
    descriptor.events = POLLIN;
    for (;;) {
        time_t remaining = deadline - stratum_monotonic_seconds();
        int milliseconds = remaining > INT_MAX / 1000 ? INT_MAX :
            remaining > 0 ? (int)remaining * 1000 : 0;
        int ready = poll(&descriptor, 1, milliseconds);
        if (ready >= 0)
            return ready > 0 && !(descriptor.revents & POLLNVAL);
        if (errno != EINTR || stratum_monotonic_seconds() >= deadline)
            return false;
    }
}

static bool stratum_reserve_socket_buffer(struct stratum_ctx *sctx, size_t min_size)
{
    if (sctx->sockbuf_size >= min_size)
        return true;
    size_t capacity = sctx->sockbuf_size ? sctx->sockbuf_size : RBUFSIZE;
    while (capacity < min_size) {
        if (capacity > (STRATUM_MAX_LINE_BYTES + RECVSIZE + 1u) / 2u) {
            capacity = STRATUM_MAX_LINE_BYTES + RECVSIZE + 1u;
            break;
        }
        capacity *= 2;
    }
    char *larger = (char *)realloc(sctx->sockbuf, capacity);
    if (!larger) {
        applog(LOG_ERR, "Cannot enlarge the Stratum receive buffer");
        return false;
    }
    sctx->sockbuf = larger;
    sctx->sockbuf_size = capacity;
    return true;
}

/* The limit is on one LINE. The buffer holds no complete line here (they
 * are taken first), so the line in progress is `used` bytes plus the block
 * up to its first newline; what follows that newline starts the next lines,
 * each shorter than a block. The whole buffered total used to be checked, so
 * a valid line just under the limit followed by more data in the same block
 * was refused. */
static bool stratum_buffer_append(struct stratum_ctx *sctx, const char *s, size_t incoming)
{
    size_t used = strlen(sctx->sockbuf);
    const char *newline = (const char *)memchr(s, '\n', incoming);
    /* the line's bytes in this block, its newline included (the limit has
     * always counted it: a line of at most STRATUM_MAX_LINE_BYTES - 1) */
    size_t line_part = newline ? (size_t)(newline - s) + 1 : incoming;
    if (used > STRATUM_MAX_LINE_BYTES || line_part > STRATUM_MAX_LINE_BYTES - used) {
        applog(LOG_ERR, "Stratum line exceeds the receive limit of %u bytes",
               (unsigned)STRATUM_MAX_LINE_BYTES);
        return false;
    }
    if (!stratum_reserve_socket_buffer(sctx, used + incoming + 1))
        return false;
    memcpy(sctx->sockbuf + used, s, incoming);
    sctx->sockbuf[used + incoming] = '\0';
    return true;
}

static bool stratum_ensure_socket_buffer(struct stratum_ctx *sctx)
{
    if (!sctx->sockbuf) {
        sctx->sockbuf = (char *)calloc(RBUFSIZE, 1);
        if (!sctx->sockbuf)
            return false;
        sctx->sockbuf_size = RBUFSIZE;
    }

    sctx->sockbuf[0] = '\0';
    return true;
}

static void stratum_reset_socket_buffer(struct stratum_ctx *sctx)
{
    if (sctx->sockbuf)
        sctx->sockbuf[0] = '\0';
}

static char *stratum_take_buffer_line(struct stratum_ctx *sctx)
{
    char *newline = strchr(sctx->sockbuf, '\n');
    if (!newline)
        return NULL;
    size_t length = (size_t)(newline - sctx->sockbuf);
    char *line = (char *)malloc(length + 1);
    if (!line) {
        applog(LOG_ERR, "Cannot allocate a complete Stratum response line");
        return NULL;
    }
    memcpy(line, sctx->sockbuf, length);
    line[length] = '\0';
    memmove(sctx->sockbuf, newline + 1, strlen(newline + 1) + 1);
    return line;
}

time_t stratum_monotonic_seconds(void)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return now.tv_sec;
}

char *stratum_recv_line_timeout(struct stratum_ctx *sctx, int timeout, bool *timed_out, bool log_timeout)
{
    if (timed_out)
        *timed_out = false;
    if (!sctx->sockbuf)
        return NULL;
    time_t deadline = stratum_monotonic_seconds() + (timeout < 1 ? 1 : timeout);
    for (;;) {
        if (strchr(sctx->sockbuf, '\n')) {
            char *line = stratum_take_buffer_line(sctx);
            if (line && opt_protocol)
                applog(LOG_INFO, "< %s", line);
            return line;
        }
        time_t remaining = deadline - stratum_monotonic_seconds();
        if (remaining <= 0) {
            if (timed_out)
                *timed_out = true;
            if (log_timeout)
                applog(LOG_ERR, "Stratum receive deadline has expired");
            return NULL;
        }
        char block[RECVSIZE];
        size_t received = 0;
        bool failed = false;
        if (sctx->use_tls) {
            pthread_mutex_lock(&stratum_sock_lock);
            CURLcode status = CURLE_RECV_ERROR;
            curl_socket_t socket = sctx->sock;
            if (sctx->curl && socket != CURL_SOCKET_BAD && socket >= 0)
                status = curl_easy_recv(sctx->curl, block, sizeof(block), &received);
            pthread_mutex_unlock(&stratum_sock_lock);
            if (status == CURLE_AGAIN) {
                remaining = deadline - stratum_monotonic_seconds();
                if (remaining <= 0 || !stratum_socket_full(socket, (int)remaining)) {
                    if (timed_out)
                        *timed_out = true;
                    if (log_timeout)
                        applog(LOG_ERR, "TLS receive readiness wait expired or failed");
                    return NULL;
                }
                continue;
            }
            failed = status != CURLE_OK || received == 0;
        } else {
            if (!stratum_socket_full(sctx->sock, (int)remaining)) {
                if (timed_out)
                    *timed_out = true;
                if (log_timeout)
                    applog(LOG_ERR, "Socket receive readiness wait expired or failed");
                return NULL;
            }
            ssize_t count = recv(sctx->sock, block, sizeof(block), MSG_DONTWAIT);
            if (count < 0 && socket_blocks())
                continue;
            failed = count <= 0;
            if (!failed)
                received = (size_t)count;
        }
        if (failed) {
            if (opt_debug)
                applog(LOG_DEBUG, "Stratum receive ended without data");
            return NULL;
        }
        if (memchr(block, '\0', received)) {
            applog(LOG_ERR, "Stratum input contains an embedded NUL byte");
            return NULL;
        }
        if (!stratum_buffer_append(sctx, block, received))
            return NULL;
    }
}

#if LIBCURL_VERSION_NUM >= 0x071101
static curl_socket_t opensocket_grab_cb(void *clientp, curlsocktype purpose, struct curl_sockaddr *addr)
{
    (void)purpose;
    curl_socket_t created = socket(addr->family, addr->socktype, addr->protocol);
    *(curl_socket_t *)clientp = created;
    return created;
}
#endif

static bool stratum_prepare_transport_locked(struct stratum_ctx *sctx, CURL **curl_out)
{
    if (sctx->curl)
        curl_easy_cleanup(sctx->curl);
    sctx->curl = curl_easy_init();
    if (!sctx->curl) {
        applog(LOG_ERR, "Cannot create a CURL transport handle");
        return false;
    }
    if (!stratum_ensure_socket_buffer(sctx)) {
        applog(LOG_ERR, "Cannot allocate the Stratum socket buffer");
        curl_easy_cleanup(sctx->curl);
        sctx->curl = NULL;
        return false;
    }
    *curl_out = sctx->curl;
    return true;
}

/* TLS is selected by URL scheme: stratum+ssl:// (xmrig convention) plus the
 * stratum+tcps:// (cpuminer), ssl:// and tls:// aliases. Everything else is
 * plain TCP, exactly as before. */
static bool stratum_url_is_tls(const char *url)
{
    return strncasecmp(url, "stratum+ssl://", 14) == 0 ||
           strncasecmp(url, "stratum+tcps://", 15) == 0 ||
           strncasecmp(url, "ssl://", 6) == 0 ||
           strncasecmp(url, "tls://", 6) == 0;
}

static bool stratum_build_curl_url(struct stratum_ctx *sctx)
{
    const char *scheme;
    char *curl_url;
    size_t buf_len;

    if (!sctx->url)
        return false;

    scheme = strstr(sctx->url, "://");
    if (!scheme)
        return false;

    sctx->use_tls = stratum_url_is_tls(sctx->url) ? 1 : 0;

    buf_len = strlen(sctx->url) + 6;
    curl_url = (char *)malloc(buf_len);
    if (!curl_url)
        return false;

    /* https:// + CURLOPT_CONNECT_ONLY makes libcurl run the TLS handshake
     * during curl_easy_perform and route curl_easy_send/recv through the
     * TLS record layer — TLS support without linking any TLS library
     * ourselves (the 2026-06-10 OpenSSL removal stands; the SONAME problem
     * is libcurl's). */
    snprintf(curl_url, buf_len, sctx->use_tls ? "https%s" : "http%s", scheme);
    free(sctx->curl_url);
    sctx->curl_url = curl_url;
    return true;
}

static void stratum_log_connect_failure(struct stratum_ctx *sctx, CURLcode rc)
{
    const char *fallback = curl_easy_strerror(rc);
    const char *detail = sctx->curl_err_str[0] ? sctx->curl_err_str : fallback;

    if (strcmp(detail, fallback) != 0)
        applog(LOG_ERR, "Stratum connection failed to %s: %s (%s)", pool_url_log(sctx->url).s, detail, fallback);
    else
        applog(LOG_ERR, "Stratum connection failed to %s: %s", pool_url_log(sctx->url).s, detail);

    switch (rc) {
    case CURLE_COULDNT_RESOLVE_HOST:
        applog(LOG_ERR, "Connect detail: DNS resolution failed for the pool host");
        break;
    case CURLE_COULDNT_RESOLVE_PROXY:
        applog(LOG_ERR, "Connect detail: proxy host resolution failed");
        break;
    case CURLE_COULDNT_CONNECT:
        applog(LOG_ERR, "Connect detail: host resolved but TCP connect to the pool failed");
        break;
    case CURLE_OPERATION_TIMEDOUT:
        applog(LOG_ERR, "Connect detail: the pool connect attempt timed out");
        break;
    default:
        break;
    }
}

static void stratum_close_transport_locked(struct stratum_ctx *sctx)
{
    if (sctx->curl) {
        curl_easy_cleanup(sctx->curl);
        sctx->curl = NULL;
    }
    if (sctx->resolve_list) {
        /* Safe only after the handle using it is gone (curl keeps the
         * CURLOPT_RESOLVE list pointer for the handle's lifetime). */
        curl_slist_free_all(sctx->resolve_list);
        sctx->resolve_list = NULL;
    }
    sctx->sock = CURL_SOCKET_BAD;
    stratum_reset_socket_buffer(sctx);
}

/* Extract "host" and numeric port from a stratum URL for the DNS-fallback
 * retry. Bracketed IPv6 literals return false (an address literal needs no
 * resolving). Missing port falls back to the scheme default so the
 * CURLOPT_RESOLVE entry matches what curl will look up. */
static bool stratum_extract_host_port(const struct stratum_ctx *sctx,
                                      char *host_out, size_t host_out_len,
                                      int *port_out)
{
    const char *p = strstr(sctx->url, "://");
    const char *host_start, *host_end, *port_str;
    size_t host_len;

    if (!p)
        return false;
    host_start = p + 3;
    host_end = strchr(host_start, '/');
    if (!host_end)
        host_end = host_start + strlen(host_start);
    /* Skip "user:pass@": the host goes to public resolvers as a query name,
     * and credentials must never leave in one. */
    for (const char *q = host_end; q > host_start; ) {
        q--;
        if (*q == '@') { host_start = q + 1; break; }
    }
    if (host_start[0] == '[')          /* IPv6 literal */
        return false;

    port_str = NULL;
    for (const char *q = host_end; q > host_start; ) {
        q--;
        if (*q == ':') { port_str = q; break; }
    }
    if (port_str) {
        char *end = NULL;
        long port = strtol(port_str + 1, &end, 10);
        if (end != host_end || port <= 0 || port > 65535)
            return false;
        *port_out = (int)port;
        host_end = port_str;
    } else {
        *port_out = sctx->use_tls ? 443 : 80;
    }

    host_len = (size_t)(host_end - host_start);
    if (host_len == 0 || host_len >= host_out_len)
        return false;
    memcpy(host_out, host_start, host_len);
    host_out[host_len] = '\0';
    return true;
}

/* On a resolver failure, try the self-contained fallback resolver (see
 * dns_fallback.h: Android subprocess getaddrinfo sandbox — which strands the
 * compiled-in dev-fee hostnames and client.reconnect targets — and
 * pool-filtering public resolvers). The result is injected into curl's DNS
 * cache via CURLOPT_RESOLVE so hostname semantics (SNI/Host) are preserved,
 * then the connect is retried once on the same handle. */
/* Seconds left of one connect attempt's STRATUM_CONNECT_TIMEOUT_MAX that
 * began at *start: the platform resolver, the fallback walk and the retry
 * all share it, so one attempt keeps the documented 30 s bound. */
static long stratum_attempt_remaining(const struct stratum_ctx *sctx,
                                      const struct timespec *start)
{
    struct timespec now;
    int timeout = miner_get_pool_timeout(sctx->pooln);
    long left;

    if (timeout > STRATUM_CONNECT_TIMEOUT_MAX)
        timeout = STRATUM_CONNECT_TIMEOUT_MAX;
    clock_gettime(CLOCK_MONOTONIC, &now);
    left = (long)timeout - (long)(now.tv_sec - start->tv_sec);
    if (left <= 0 || devfee_setup_expired(sctx->pooln))
        return 0;
    /* The dev slot is also bounded by what is left of the slice NOW (not
     * the slice remainder at the attempt's start minus elapsed again). */
    return (long)devfee_clamp_setup_timeout(sctx->pooln, (int)left);
}

static CURLcode stratum_retry_with_dns_fallback(struct stratum_ctx *sctx,
                                                CURL *curl, CURLcode rc,
                                                const struct timespec *start)
{
    char host[256];
    char ips[DNS_FALLBACK_MAX_IPS][DNS_FALLBACK_ADDRSTRLEN];
    /* "host:port:" + comma-joined address list */
    char entry[sizeof(host) + 8 +
               DNS_FALLBACK_MAX_IPS * (DNS_FALLBACK_ADDRSTRLEN + 1)];
    struct curl_slist *resolve;
    int port = 0, n, i;
    size_t off;

    if (rc != CURLE_COULDNT_RESOLVE_HOST)
        return rc;
    if (!stratum_extract_host_port(sctx, host, sizeof(host), &port))
        return rc;
    /* A platform resolver that hung for most of the attempt leaves little
     * for the walk and the retry (dns_fallback_resolve: 0 = its own 10 s,
     * so pass at least 1). */
    long left = stratum_attempt_remaining(sctx, start);
    if (left < 2)
        return rc;
    n = dns_fallback_resolve(host, ips, DNS_FALLBACK_MAX_IPS, (int)left - 1);
    if (n <= 0)
        return rc;
    left = stratum_attempt_remaining(sctx, start);
    if (left <= 0)
        return rc;

    /* One CURLOPT_RESOLVE entry with EVERY address (comma list, curl ≥7.59):
     * libcurl walks the candidates itself, so a dead first A record — pools
     * run round-robin DNS — no longer strands the whole fallback. */
    off = (size_t)snprintf(entry, sizeof(entry), "%s:%d:%s", host, port, ips[0]);
    for (i = 1; i < n && off < sizeof(entry); i++)
        off += (size_t)snprintf(entry + off, sizeof(entry) - off, ",%s", ips[i]);
    resolve = curl_slist_append(NULL, entry);
    if (!resolve)
        return rc;

    applog(LOG_WARNING,
           "DNS: platform resolver failed for %s — fallback resolver got %d address(es) (first %s), retrying",
           host, n, ips[0]);
    if (sctx->resolve_list)
        curl_slist_free_all(sctx->resolve_list);
    sctx->resolve_list = resolve;
    curl_easy_setopt(curl, CURLOPT_RESOLVE, resolve);
    /* The retry gets what is left of the attempt (and of a dev slice). */
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, left);
    sctx->curl_err_str[0] = '\0';
    return curl_easy_perform(curl);
}

void stratum_close_transport(struct stratum_ctx *sctx)
{
    pthread_mutex_lock(&stratum_sock_lock);
    stratum_close_transport_locked(sctx);
    pthread_mutex_unlock(&stratum_sock_lock);
}

bool stratum_connect(struct stratum_ctx *sctx)
{
    CURL *curl;
    int rc;

    if (!sctx->url || !sctx->url[0]) {
        applog(LOG_ERR, "No stratum URL configured");
        return false;
    }
    /* The dev slot never starts a connect after its slice has ended. */
    if (devfee_setup_expired(sctx->pooln))
        return false;

    pthread_mutex_lock(&stratum_sock_lock);
    if (!stratum_prepare_transport_locked(sctx, &curl)) {
        pthread_mutex_unlock(&stratum_sock_lock);
        return false;
    }
    pthread_mutex_unlock(&stratum_sock_lock);

    if (!stratum_build_curl_url(sctx)) {
        applog(LOG_ERR, "Failed to build CURL URL for %s", pool_url_log(sctx->url).s);
        stratum_close_transport(sctx);
        return false;
    }

    if (sctx->use_tls) {
        const curl_version_info_data *ci = curl_version_info(CURLVERSION_NOW);
        if (!ci || !(ci->features & CURL_VERSION_SSL)) {
            applog(LOG_ERR,
                   "stratum+ssl requested but TLS is not supported by this libcurl build "
                   "(%s) — use stratum+tcp or a TLS-enabled libcurl",
                   ci && ci->version ? ci->version : "unknown");
            stratum_close_transport(sctx);
            return false;
        }
    }

    sctx->curl_err_str[0] = '\0';
    curl_easy_setopt(curl, CURLOPT_ERRORBUFFER, sctx->curl_err_str);
    curl_easy_setopt(curl, CURLOPT_URL, sctx->curl_url);
    curl_easy_setopt(curl, CURLOPT_PROXY, "");
    curl_easy_setopt(curl, CURLOPT_CONNECT_ONLY, 1L);
    curl_easy_setopt(curl, CURLOPT_FRESH_CONNECT, 1L);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, stratum_connect_timeout(sctx));
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(curl, CURLOPT_TCP_NODELAY, 1L);
#if LIBCURL_VERSION_NUM >= 0x071101
    curl_easy_setopt(curl, CURLOPT_OPENSOCKETDATA, &sctx->sock);
    curl_easy_setopt(curl, CURLOPT_OPENSOCKETFUNCTION, opensocket_grab_cb);
#endif
#if LIBCURL_VERSION_NUM >= 0x070f06
    curl_easy_setopt(curl, CURLOPT_SOCKOPTFUNCTION, sockopt_keepalive_cb);
#endif
    if (opt_protocol)
        curl_easy_setopt(curl, CURLOPT_VERBOSE, 1L);
    if (sctx->use_tls) {
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 0L);
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);
    }

    /* The pool's own address list (config "resolve"), for its configured URL
     * only: a client.reconnect target (sctx->url rewritten) resolves normally
     * -- it may be another host, or the same host on another port. */
    if (sctx->pooln >= 0 && sctx->pooln < num_pools && pools[sctx->pooln].resolve[0] &&
        sctx->url && strcmp(sctx->url, pools[sctx->pooln].resolve_url) == 0) {
        char host[256], entry[sizeof(host) + 8 + sizeof(pools[0].resolve)];
        int port = 0;
        unsigned char probe[sizeof(struct in6_addr)];
        if (stratum_extract_host_port(sctx, host, sizeof(host), &port) &&
            inet_pton(AF_INET, host, probe) != 1) {
            snprintf(entry, sizeof(entry), "%s:%d:%s", host, port, pools[sctx->pooln].resolve);
            struct curl_slist *resolve = curl_slist_append(NULL, entry);
            if (resolve) {
                if (sctx->resolve_list)
                    curl_slist_free_all(sctx->resolve_list);
                sctx->resolve_list = resolve;
                curl_easy_setopt(curl, CURLOPT_RESOLVE, resolve);
                if (opt_debug)
                    applog(LOG_DEBUG, "Pool %s: using the configured addresses %s",
                           host, pools[sctx->pooln].resolve);
            }
        }
    }

    struct timespec attempt_start;
    clock_gettime(CLOCK_MONOTONIC, &attempt_start);
    rc = curl_easy_perform(curl);
    if (rc)
        rc = stratum_retry_with_dns_fallback(sctx, curl, (CURLcode)rc, &attempt_start);
    if (rc) {
        stratum_log_connect_failure(sctx, (CURLcode)rc);
        stratum_close_transport(sctx);
        return false;
    }

    /* The opensocket callback records every socket curl OPENS, so after a
     * dual-stack race (happy eyeballs: the second family is tried ~200 ms
     * after the first) it may hold the loser, which curl has already closed.
     * Ask curl which socket it actually connected. */
#if LIBCURL_VERSION_NUM >= 0x072d00
    curl_socket_t active = CURL_SOCKET_BAD;
    if (curl_easy_getinfo(curl, CURLINFO_ACTIVESOCKET, &active) == CURLE_OK &&
        active != CURL_SOCKET_BAD) {
        pthread_mutex_lock(&stratum_sock_lock);
        sctx->sock = active;
        pthread_mutex_unlock(&stratum_sock_lock);
    }
#elif LIBCURL_VERSION_NUM < 0x071101
    curl_easy_getinfo(curl, CURLINFO_LASTSOCKET, (long *)&sctx->sock);
#endif

    return true;
}

void stratum_request_shutdown(struct stratum_ctx *sctx)
{
    pthread_mutex_lock(&stratum_sock_lock);
    if (sctx->sock != CURL_SOCKET_BAD)
        shutdown(sctx->sock, SHUT_RDWR);
    pthread_mutex_unlock(&stratum_sock_lock);
}

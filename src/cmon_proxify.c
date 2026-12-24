#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

static int (*real_connect)(int, const struct sockaddr *, socklen_t) = NULL;

struct proxy_cfg {
    int enabled;
    int is_socks5;
    struct sockaddr_in addr;
};

static struct proxy_cfg g_proxy = {0};
static int g_init = 0;

static void init_proxy(void) {
    if (g_init) return;
    g_init = 1;
    if (!real_connect) real_connect = dlsym(RTLD_NEXT, "connect");

    const char *env = getenv("CMON_FULL_PROXY");
    if (!env || !env[0]) return;

    const char *p = env;
    int is_socks5 = 0;
    if (strncasecmp(p, "socks5://", 9) == 0) {
        is_socks5 = 1;
        p += 9;
    } else if (strncasecmp(p, "http://", 7) == 0) {
        p += 7;
    } else if (strncasecmp(p, "https://", 8) == 0) {
        p += 8;
    }

    char host[256] = {0};
    const char *colon = strrchr(p, ':');
    if (!colon || colon == p) return;
    size_t hlen = (size_t)(colon - p);
    if (hlen >= sizeof(host)) return;
    memcpy(host, p, hlen);
    host[hlen] = 0;
    int port = atoi(colon + 1);
    if (port <= 0 || port > 65535) return;

    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    char port_s[16];
    snprintf(port_s, sizeof(port_s), "%d", port);
    if (getaddrinfo(host, port_s, &hints, &res) != 0 || !res) return;

    memcpy(&g_proxy.addr, res->ai_addr, sizeof(struct sockaddr_in));
    freeaddrinfo(res);
    g_proxy.is_socks5 = is_socks5;
    g_proxy.enabled = 1;
}

static int send_all(int fd, const void *buf, size_t len) {
    const unsigned char *p = (const unsigned char *)buf;
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, p + sent, len - sent, MSG_NOSIGNAL);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            return -1;
        }
        sent += (size_t)n;
    }
    return 0;
}

static int recv_all(int fd, void *buf, size_t len) {
    unsigned char *p = (unsigned char *)buf;
    size_t got = 0;
    while (got < len) {
        ssize_t n = recv(fd, p + got, len - got, 0);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            return -1;
        }
        got += (size_t)n;
    }
    return 0;
}

static int http_connect_handshake(int fd, const char *ip, int port) {
    char req[512];
    int rlen = snprintf(req, sizeof(req),
                        "CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\nProxy-Connection: keep-alive\r\n\r\n",
                        ip, port, ip, port);
    if (send_all(fd, req, (size_t)rlen) < 0) return -1;

    char resp[1024];
    size_t pos = 0;
    while (pos < sizeof(resp) - 1) {
        ssize_t n = recv(fd, resp + pos, 1, 0);
        if (n <= 0) return -1;
        pos++;
        resp[pos] = 0;
        if (pos >= 4 && strstr(resp, "\r\n\r\n")) break;
    }
    if (strstr(resp, " 200") == NULL) return -1;
    return 0;
}

static int socks5_handshake(int fd, const struct in_addr *dst_ip, uint16_t dst_port_nbo) {
    unsigned char greet[3] = {0x05, 0x01, 0x00}; /* SOCKS5, 1 method, no auth */
    if (send_all(fd, greet, 3) < 0) return -1;
    unsigned char greet_resp[2];
    if (recv_all(fd, greet_resp, 2) < 0) return -1;
    if (greet_resp[0] != 0x05 || greet_resp[1] != 0x00) return -1;

    unsigned char req[10];
    req[0] = 0x05; /* VER */
    req[1] = 0x01; /* CONNECT */
    req[2] = 0x00; /* RSV */
    req[3] = 0x01; /* ATYP = IPv4 */
    memcpy(req + 4, &dst_ip->s_addr, 4);
    memcpy(req + 8, &dst_port_nbo, 2);
    if (send_all(fd, req, 10) < 0) return -1;

    unsigned char resp[4];
    if (recv_all(fd, resp, 4) < 0) return -1;
    if (resp[0] != 0x05 || resp[1] != 0x00) return -1;
    /* drain bound address */
    if (resp[3] == 0x01) {
        unsigned char rest[6];
        if (recv_all(fd, rest, 6) < 0) return -1;
    } else if (resp[3] == 0x03) {
        unsigned char alen = 0;
        if (recv_all(fd, &alen, 1) < 0) return -1;
        unsigned char rest[258];
        if (recv_all(fd, rest, (size_t)alen + 2) < 0) return -1;
    } else if (resp[3] == 0x04) {
        unsigned char rest[18];
        if (recv_all(fd, rest, 18) < 0) return -1;
    }
    return 0;
}

int connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    if (!real_connect) real_connect = dlsym(RTLD_NEXT, "connect");
    init_proxy();

    if (!g_proxy.enabled || !addr || addr->sa_family != AF_INET)
        return real_connect(sockfd, addr, addrlen);

    int stype = 0;
    socklen_t slen = sizeof(stype);
    if (getsockopt(sockfd, SOL_SOCKET, SO_TYPE, &stype, &slen) != 0 || stype != SOCK_STREAM)
        return real_connect(sockfd, addr, addrlen);

    const struct sockaddr_in *dst = (const struct sockaddr_in *)addr;
    uint32_t ip_hbo = ntohl(dst->sin_addr.s_addr);
    /* Skip loopback (127.0.0.0/8), unspecified (0.0.0.0), and connections to the proxy itself */
    if ((ip_hbo >> 24) == 127 || ip_hbo == 0)
        return real_connect(sockfd, addr, addrlen);
    if (dst->sin_addr.s_addr == g_proxy.addr.sin_addr.s_addr &&
        dst->sin_port == g_proxy.addr.sin_port)
        return real_connect(sockfd, addr, addrlen);

    int flags = fcntl(sockfd, F_GETFL, 0);
    int was_nonblock = (flags >= 0 && (flags & O_NONBLOCK));
    if (was_nonblock)
        fcntl(sockfd, F_SETFL, flags & ~O_NONBLOCK);

    struct timeval tv = {8, 0};
    setsockopt(sockfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(sockfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    int rc = real_connect(sockfd, (const struct sockaddr *)&g_proxy.addr, sizeof(g_proxy.addr));
    if (rc == 0) {
        if (g_proxy.is_socks5) {
            rc = socks5_handshake(sockfd, &dst->sin_addr, dst->sin_port);
        } else {
            char ip_s[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &dst->sin_addr, ip_s, sizeof(ip_s));
            rc = http_connect_handshake(sockfd, ip_s, ntohs(dst->sin_port));
        }
        if (rc != 0) errno = ECONNREFUSED;
    }

    if (was_nonblock)
        fcntl(sockfd, F_SETFL, flags);

    return rc;
}

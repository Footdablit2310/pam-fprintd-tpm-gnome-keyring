// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 Footdablit2310
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#define MAX_PASSWORD 4096
#define OP_UNLOCK 1
#define RESULT_OK 0
#define RESULT_DENIED 1
#define RESULT_NO_DAEMON 3

static int read_full(int fd, void *buffer, size_t length) {
    unsigned char *p = buffer;
    while (length) {
        ssize_t n = read(fd, p, length);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        p += (size_t)n;
        length -= (size_t)n;
    }
    return 0;
}

static int write_full(int fd, const void *buffer, size_t length) {
    const unsigned char *p = buffer;
    while (length) {
        ssize_t n = write(fd, p, length);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        p += (size_t)n;
        length -= (size_t)n;
    }
    return 0;
}

static int send_credentials(int fd) {
    char byte = 0;
    struct iovec iov = { .iov_base = &byte, .iov_len = 1 };
    char control[CMSG_SPACE(sizeof(struct ucred))];
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    memset(control, 0, sizeof(control));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control;
    msg.msg_controllen = sizeof(control);
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_CREDENTIALS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(struct ucred));
    struct ucred cred = { .pid = getpid(), .uid = getuid(), .gid = getgid() };
    memcpy(CMSG_DATA(cmsg), &cred, sizeof(cred));
    for (;;) {
        if (sendmsg(fd, &msg, 0) == 1) return 0;
        if (errno != EINTR) return -1;
    }
}

int main(int argc, char **argv) {
    if (argc != 2 || strlen(argv[1]) >= sizeof(((struct sockaddr_un *)0)->sun_path)) {
        fprintf(stderr, "Usage: fprintd-tpm-verify /run/user/UID/keyring/control\n");
        return 12;
    }
    char password[MAX_PASSWORD + 1] = {0};
    if (mlock(password, sizeof(password)) != 0) {
        /* Locking memory is best-effort; do not prevent verification on low limits. */
    }
    size_t used = 0;
    while (used < MAX_PASSWORD) {
        ssize_t n = read(STDIN_FILENO, password + used, MAX_PASSWORD - used);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) { explicit_bzero(password, sizeof(password)); return 12; }
        if (n == 0) break;
        used += (size_t)n;
    }
    if (used == MAX_PASSWORD) {
        char extra;
        if (read(STDIN_FILENO, &extra, 1) > 0) {
            explicit_bzero(password, sizeof(password));
            return 12;
        }
    }
    while (used && (password[used - 1] == '\n' || password[used - 1] == '\r')) --used;
    if (!used || memchr(password, '\0', used)) {
        explicit_bzero(password, sizeof(password));
        return 10;
    }

    struct stat st;
    if (lstat(argv[1], &st) != 0) {
        explicit_bzero(password, sizeof(password));
        return errno == ENOENT ? 11 : 12;
    }
    if (!S_ISSOCK(st.st_mode) || st.st_uid != getuid()) {
        explicit_bzero(password, sizeof(password));
        return 12;
    }

    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) { explicit_bzero(password, sizeof(password)); return 12; }
    struct sockaddr_un address;
    memset(&address, 0, sizeof(address));
    address.sun_family = AF_UNIX;
    strcpy(address.sun_path, argv[1]);
    if (connect(fd, (struct sockaddr *)&address, sizeof(address)) != 0) {
        int e = errno;
        close(fd);
        explicit_bzero(password, sizeof(password));
        return e == ECONNREFUSED || e == ENOENT ? 11 : 12;
    }

    struct ucred peer;
    socklen_t peer_len = sizeof(peer);
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &peer_len) != 0 ||
        peer_len != sizeof(peer) || peer.uid != getuid() ||
        send_credentials(fd) != 0) {
        close(fd);
        explicit_bzero(password, sizeof(password));
        return 12;
    }

    uint32_t packet_len = htonl((uint32_t)(12 + used));
    uint32_t operation = htonl(OP_UNLOCK);
    uint32_t password_len = htonl((uint32_t)used);
    int ok = write_full(fd, &packet_len, 4) == 0 &&
             write_full(fd, &operation, 4) == 0 &&
             write_full(fd, &password_len, 4) == 0 &&
             write_full(fd, password, used) == 0;
    explicit_bzero(password, sizeof(password));
    if (!ok) { close(fd); return 12; }

    uint32_t response_len = 0, response = 0;
    ok = read_full(fd, &response_len, 4) == 0 &&
         ntohl(response_len) == 8 &&
         read_full(fd, &response, 4) == 0;
    close(fd);
    if (!ok) return 12;
    response = ntohl(response);
    if (response == RESULT_OK) return 0;
    if (response == RESULT_DENIED) return 10;
    if (response == RESULT_NO_DAEMON) return 11;
    return 12;
}

// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 Footdablit2310

#define _DEFAULT_SOURCE
#define PAM_SM_AUTH

#include <security/pam_modules.h>
#include <security/pam_ext.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_USERNAME_LENGTH 64
#define MAX_PASSWORD_LENGTH 4096
#define CREDENTIAL_PATH_FORMAT "/etc/credstore.encrypted/fprintd-gnome-keyring-%s.cred"
#define SYSTEMD_CREDS_PATH "/usr/bin/systemd-creds"

static int is_valid_username(const char *user) {
    if (!user || !*user || strlen(user) > MAX_USERNAME_LENGTH) {
        return 0;
    }

    for (const char *p = user; *p; ++p) {
        if (!( (*p >= 'a' && *p <= 'z') ||
               (*p >= 'A' && *p <= 'Z') ||
               (*p >= '0' && *p <= '9') ||
               *p == '_' || *p == '-' )) {
            return 0;
        }
    }

    return 1;
}

static int wait_for_child(pid_t pid, int *status) {
    pid_t result;

    do {
        result = waitpid(pid, status, 0);
    } while (result < 0 && errno == EINTR);

    return result == pid;
}

PAM_EXTERN int pam_sm_authenticate(pam_handle_t *pamh, int flags,
                                   int argc, const char **argv) {
    (void)flags;
    (void)argc;
    (void)argv;

    const void *service = NULL;
    if (pam_get_item(pamh, PAM_SERVICE, &service) != PAM_SUCCESS ||
        !service || strcmp((const char *)service, "gdm-fingerprint") != 0) {
        return PAM_IGNORE;
    }

    const void *existing_tok = NULL;
    if (pam_get_item(pamh, PAM_AUTHTOK, &existing_tok) == PAM_SUCCESS &&
        existing_tok != NULL) {
        return PAM_IGNORE;
    }

    const char *user = NULL;
    if (pam_get_user(pamh, &user, NULL) != PAM_SUCCESS ||
        !is_valid_username(user)) {
        return PAM_IGNORE;
    }

    char cred_path[256];
    int path_len = snprintf(cred_path, sizeof(cred_path),
                            CREDENTIAL_PATH_FORMAT, user);
    if (path_len < 0 || (size_t)path_len >= sizeof(cred_path)) {
        return PAM_IGNORE;
    }

    int pipefd[2];
    if (pipe(pipefd) != 0) {
        return PAM_IGNORE;
    }

    /* Prevent unrelated descriptors from leaking into systemd-creds. */
    (void)fcntl(pipefd[0], F_SETFD, FD_CLOEXEC);
    (void)fcntl(pipefd[1], F_SETFD, FD_CLOEXEC);

    pid_t pid = fork();
    if (pid < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        return PAM_IGNORE;
    }

    if (pid == 0) {
        close(pipefd[0]);

        if (dup2(pipefd[1], STDOUT_FILENO) < 0) {
            _exit(127);
        }
        close(pipefd[1]);

        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            (void)dup2(devnull, STDERR_FILENO);
            close(devnull);
        }

        char *const args[] = {
            SYSTEMD_CREDS_PATH, "decrypt", cred_path, "-", NULL
        };
        char *const envp[] = { NULL };
        execve(SYSTEMD_CREDS_PATH, args, envp);
        _exit(127);
    }

    close(pipefd[1]);

    char password[MAX_PASSWORD_LENGTH + 1] = {0};
    int locked = (mlock(password, sizeof(password)) == 0);
    size_t used = 0;
    int read_ok = 1;

    for (;;) {
        char extra;
        void *destination = used < MAX_PASSWORD_LENGTH
            ? (void *)(password + used)
            : (void *)&extra;
        size_t available = used < MAX_PASSWORD_LENGTH
            ? MAX_PASSWORD_LENGTH - used
            : 1;

        ssize_t count = read(pipefd[0], destination, available);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count < 0) {
            read_ok = 0;
            break;
        }
        if (count == 0) {
            break;
        }
        if (used == MAX_PASSWORD_LENGTH) {
            read_ok = 0;
            break;
        }
        used += (size_t)count;
    }

    close(pipefd[0]);

    int status = 0;
    int child_ok = wait_for_child(pid, &status) &&
                   WIFEXITED(status) && WEXITSTATUS(status) == 0;

    if (read_ok && child_ok && used > 0 && used <= MAX_PASSWORD_LENGTH) {
        password[used] = '\0';
        /* PAM_AUTHTOK is a C string; reject embedded NUL bytes rather than
           silently changing the password that systemd-creds returned. */
        if (memchr(password, '\0', used) == NULL) {
            (void)pam_set_item(pamh, PAM_AUTHTOK, password);
        }
    }

    explicit_bzero(password, sizeof(password));
    if (locked) {
        (void)munlock(password, sizeof(password));
    }

    return PAM_IGNORE;
}

PAM_EXTERN int pam_sm_setcred(pam_handle_t *pamh, int flags,
                              int argc, const char **argv) {
    (void)pamh;
    (void)flags;
    (void)argc;
    (void)argv;
    return PAM_IGNORE;
}

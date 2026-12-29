// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 Footdablit2310

#define _DEFAULT_SOURCE
#define PAM_SM_AUTH

#include <security/pam_modules.h>
#include <security/pam_ext.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <sys/types.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>

#define MAX_USERNAME_LENGTH 64
#define MAX_PASSWORD_LENGTH 4096
#define CREDENTIAL_PATH_FORMAT "/etc/credstore.encrypted/fprintd-gnome-keyring-%s.cred"
#define SYSTEMD_CREDS_PATH "/usr/bin/systemd-creds"

/*
 * Diagnostic policy:
 * - Never log a password, PAM_AUTHTOK, decrypted bytes, or credential contents.
 * - Avoid logging usernames and credential paths.
 * - Log stage names and return/status codes so failures can be correlated.
 */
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

    pam_syslog(pamh, LOG_NOTICE, "credential helper: authentication hook entered");

    const void *service = NULL;
    int pam_rc = pam_get_item(pamh, PAM_SERVICE, &service);
    if (pam_rc != PAM_SUCCESS || !service) {
        pam_syslog(pamh, LOG_ERR,
                   "credential helper: cannot read PAM_SERVICE (pam_rc=%d)",
                   pam_rc);
        return PAM_IGNORE;
    }

    if (strcmp((const char *)service, "gdm-fingerprint") != 0) {
        pam_syslog(pamh, LOG_DEBUG,
                   "credential helper: ignoring unsupported PAM service");
        return PAM_IGNORE;
    }

    const void *existing_tok = NULL;
    pam_rc = pam_get_item(pamh, PAM_AUTHTOK, &existing_tok);
    if (pam_rc != PAM_SUCCESS) {
        pam_syslog(pamh, LOG_ERR,
                   "credential helper: pam_get_item(PAM_AUTHTOK) failed (pam_rc=%d)",
                   pam_rc);
        return PAM_IGNORE;
    }
    if (existing_tok != NULL) {
        pam_syslog(pamh, LOG_NOTICE,
                   "credential helper: existing PAM_AUTHTOK present; leaving it unchanged");
        return PAM_IGNORE;
    }
    pam_syslog(pamh, LOG_DEBUG,
               "credential helper: PAM_AUTHTOK is not yet populated");

    const char *user = NULL;
    pam_rc = pam_get_user(pamh, &user, NULL);
    if (pam_rc != PAM_SUCCESS) {
        pam_syslog(pamh, LOG_ERR,
                   "credential helper: pam_get_user failed (pam_rc=%d)", pam_rc);
        return PAM_IGNORE;
    }
    if (!is_valid_username(user)) {
        pam_syslog(pamh, LOG_ERR,
                   "credential helper: username missing or rejected by validation");
        return PAM_IGNORE;
    }

    char cred_path[256];
    int path_len = snprintf(cred_path, sizeof(cred_path),
                            CREDENTIAL_PATH_FORMAT, user);
    if (path_len < 0 || (size_t)path_len >= sizeof(cred_path)) {
        pam_syslog(pamh, LOG_ERR,
                   "credential helper: credential path construction failed (length=%d)",
                   path_len);
        return PAM_IGNORE;
    }

    int pipefd[2];
    if (pipe(pipefd) != 0) {
        int saved_errno = errno;
        pam_syslog(pamh, LOG_ERR,
                   "credential helper: pipe creation failed (errno=%d: %s)",
                   saved_errno, strerror(saved_errno));
        return PAM_IGNORE;
    }
    pam_syslog(pamh, LOG_DEBUG, "credential helper: decryption pipe created");

    /* Prevent unrelated descriptors from leaking into systemd-creds. */
    if (fcntl(pipefd[0], F_SETFD, FD_CLOEXEC) < 0 ||
        fcntl(pipefd[1], F_SETFD, FD_CLOEXEC) < 0) {
        int saved_errno = errno;
        pam_syslog(pamh, LOG_ERR,
                   "credential helper: setting close-on-exec failed (errno=%d: %s)",
                   saved_errno, strerror(saved_errno));
        close(pipefd[0]);
        close(pipefd[1]);
        return PAM_IGNORE;
    }

    pid_t pid = fork();
    if (pid < 0) {
        int saved_errno = errno;
        close(pipefd[0]);
        close(pipefd[1]);
        pam_syslog(pamh, LOG_ERR,
                   "credential helper: fork failed (errno=%d: %s)",
                   saved_errno, strerror(saved_errno));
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
    pam_syslog(pamh, LOG_DEBUG,
               "credential helper: decryption process started (pid=%ld)",
               (long)pid);

    char password[MAX_PASSWORD_LENGTH + 1] = {0};
    int locked = (mlock(password, sizeof(password)) == 0);
    if (!locked) {
        int saved_errno = errno;
        pam_syslog(pamh, LOG_WARNING,
                   "credential helper: mlock failed; continuing with stack buffer (errno=%d: %s)",
                   saved_errno, strerror(saved_errno));
    } else {
        pam_syslog(pamh, LOG_DEBUG,
                   "credential helper: password buffer successfully mlocked");
    }

    size_t used = 0;
    int read_ok = 1;
    int read_errno = 0;
    int oversized = 0;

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
            read_errno = errno;
            break;
        }
        if (count == 0) {
            break;
        }
        if (used == MAX_PASSWORD_LENGTH) {
            read_ok = 0;
            oversized = 1;
            break;
        }
        used += (size_t)count;
    }

    close(pipefd[0]);

    if (oversized) {
        pam_syslog(pamh, LOG_ERR,
                   "credential helper: decrypted credential exceeded maximum length (%d bytes)",
                   MAX_PASSWORD_LENGTH);
    } else if (!read_ok) {
        pam_syslog(pamh, LOG_ERR,
                   "credential helper: reading decrypted credential failed (errno=%d: %s)",
                   read_errno, strerror(read_errno));
    } else {
        pam_syslog(pamh, LOG_DEBUG,
                   "credential helper: decryption pipe reached EOF (bytes_read=%zu)",
                   used);
    }

    int status = 0;
    int waited = wait_for_child(pid, &status);
    if (!waited) {
        int saved_errno = errno;
        pam_syslog(pamh, LOG_ERR,
                   "credential helper: waitpid failed (pid=%ld, errno=%d: %s)",
                   (long)pid, saved_errno, strerror(saved_errno));
    }

    int child_ok = waited && WIFEXITED(status) && WEXITSTATUS(status) == 0;
    if (waited && WIFEXITED(status)) {
        pam_syslog(pamh, child_ok ? LOG_DEBUG : LOG_ERR,
                   "credential helper: systemd-creds exited (pid=%ld, exit_status=%d)",
                   (long)pid, WEXITSTATUS(status));
    } else if (waited && WIFSIGNALED(status)) {
        pam_syslog(pamh, LOG_ERR,
                   "credential helper: systemd-creds terminated by signal (pid=%ld, signal=%d)",
                   (long)pid, WTERMSIG(status));
    } else if (waited) {
        pam_syslog(pamh, LOG_ERR,
                   "credential helper: systemd-creds ended with an unexpected wait status (pid=%ld)",
                   (long)pid);
    }

    if (!read_ok || !child_ok || used == 0 || used > MAX_PASSWORD_LENGTH) {
        pam_syslog(pamh, LOG_ERR,
                   "credential helper: refusing token handoff (read_ok=%d, child_ok=%d, bytes_read=%zu)",
                   read_ok, child_ok, used);
    } else {
        password[used] = '\0';
        /* PAM_AUTHTOK is a C string; reject embedded NUL bytes rather than
           silently changing the password that systemd-creds returned. */
        if (memchr(password, '\0', used) != NULL) {
            pam_syslog(pamh, LOG_ERR,
                       "credential helper: decrypted credential contains an embedded NUL; refusing token handoff");
        } else {
            pam_syslog(pamh, LOG_DEBUG,
                       "credential helper: decrypted credential passed length and NUL checks");
            pam_rc = pam_set_item(pamh, PAM_AUTHTOK, password);
            if (pam_rc == PAM_SUCCESS) {
                pam_syslog(pamh, LOG_NOTICE,
                           "credential helper: pam_set_item(PAM_AUTHTOK) succeeded");
            } else {
                pam_syslog(pamh, LOG_ERR,
                           "credential helper: pam_set_item(PAM_AUTHTOK) failed (pam_rc=%d)",
                           pam_rc);
            }
        }
    }

    explicit_bzero(password, sizeof(password));
    pam_syslog(pamh, LOG_DEBUG, "credential helper: password buffer explicitly wiped");
    if (locked) {
        if (munlock(password, sizeof(password)) != 0) {
            int saved_errno = errno;
            pam_syslog(pamh, LOG_WARNING,
                       "credential helper: munlock failed (errno=%d: %s)",
                       saved_errno, strerror(saved_errno));
        } else {
            pam_syslog(pamh, LOG_DEBUG,
                       "credential helper: password buffer successfully munlocked");
        }
    }

    pam_syslog(pamh, LOG_NOTICE,
               "credential helper: authentication hook finished; returning PAM_IGNORE");
    return PAM_IGNORE;
}

PAM_EXTERN int pam_sm_setcred(pam_handle_t *pamh, int flags,
                              int argc, const char **argv) {
    (void)flags;
    (void)argc;
    (void)argv;
    pam_syslog(pamh, LOG_DEBUG,
               "credential helper: setcred hook invoked; returning PAM_IGNORE");
    return PAM_IGNORE;
}

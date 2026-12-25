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
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int is_valid_username(const char *user) {
    if (!user || !*user || strlen(user) > 64) {
        return 0;
    }
    for (const char *p = user; *p; p++) {
        if (!((*p >= 'a' && *p <= 'z') ||
              (*p >= 'A' && *p <= 'Z') ||
              (*p >= '0' && *p <= '9') ||
              *p == '_' || *p == '-')) {
            return 0;
        }
    }
    return 1;
}

PAM_EXTERN int pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char **argv) {
    (void)flags;
    (void)argc;
    (void)argv;

    const void *service = NULL;
    if (pam_get_item(pamh, PAM_SERVICE, &service) != PAM_SUCCESS ||
        !service || strcmp((const char *)service, "gdm-fingerprint") != 0) {
        return PAM_IGNORE;
    }

    const void *existing_tok = NULL;
    if (pam_get_item(pamh, PAM_AUTHTOK, &existing_tok) == PAM_SUCCESS && existing_tok != NULL) {
        return PAM_IGNORE;
    }

    const char *user = NULL;
    if (pam_get_user(pamh, &user, NULL) != PAM_SUCCESS || !is_valid_username(user)) {
        return PAM_IGNORE;
    }

    char cred_path[256];
    int path_len = snprintf(cred_path, sizeof(cred_path),
                            "/etc/credstore.encrypted/fprintd-gnome-keyring-%s.cred", user);
    if (path_len < 0 || (size_t)path_len >= sizeof(cred_path) || access(cred_path, R_OK) != 0) {
        return PAM_IGNORE;
    }

    int pipefd[2];
    if (pipe(pipefd) != 0) {
        return PAM_IGNORE;
    }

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
            dup2(devnull, STDERR_FILENO);
            close(devnull);
        }

        char *const args[] = {"/usr/bin/systemd-creds", "decrypt", cred_path, "-", NULL};
        char *const envp[] = {NULL};
        execve(args[0], args, envp);
        _exit(127);
    }

    close(pipefd[1]);

    char pass[256] = {0};
    int locked = (mlock(pass, sizeof(pass)) == 0);

    ssize_t n = read(pipefd[0], pass, sizeof(pass) - 1);
    close(pipefd[0]);

    int status = 0;
    waitpid(pid, &status, 0);

    if (WIFEXITED(status) && WEXITSTATUS(status) == 0 && n > 0) {
        pass[strcspn(pass, "\r\n")] = '\0';
        if (strlen(pass) > 0) {
            pam_set_item(pamh, PAM_AUTHTOK, pass);
        }
    }

    explicit_bzero(pass, sizeof(pass));
    if (locked) {
        munlock(pass, sizeof(pass));
    }

    return PAM_IGNORE;
}

PAM_EXTERN int pam_sm_setcred(pam_handle_t *pamh, int flags, int argc, const char **argv) {
    (void)pamh;
    (void)flags;
    (void)argc;
    (void)argv;
    return PAM_IGNORE;
}

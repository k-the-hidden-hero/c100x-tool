/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 c100x Contributors
 *
 * Temporary diagnostic library wrapper (libapplogger.so.1) for BTicino Classe 100X.
 *
 * Purpose:
 *   Loaded at boot via LD_LIBRARY_PATH (/home/bticino/cfg/extra/usbkey_dir/lib)
 *   while forwarding all real libapplogger symbols to libapplogger_real.so.1
 *   via DT_NEEDED (requires -Wl,--no-as-needed so BIND_NOW binaries resolve all
 *   imported logger symbols). Spawns a single-instance background diagnostic
 *   shell bound to USB RNDIS (usb0) on TCP DIAG_PORT (default 50003, permitted
 *   by the factory firewall) for initial key-only Dropbear SSH provisioning.
 *   MUST be removed from usbkey_dir/lib after SSH verification to restore Full Ops.
 *
 * Hardening notes:
 *   - static constructor (not exported in .dynsym).
 *   - Double-fork + waitpid() prevents zombie children in bt_daemon / fac.sh.
 *   - Redirects stdio (0/1/2) to /dev/null, chdir("/"), closes all inherited
 *     fds >= 3 (via /proc/self/fd with RLIMIT fallback) so init pipes never hang.
 *   - Single-instance flock on /var/run/.c100x-diag.lock (O_NOFOLLOW) + PID file
 *     (/var/run/c100x-diag.pid) so cleanup.sh can stop the daemon immediately.
 *   - Binds to DIAG_IFACE ("usb0") via SO_BINDTODEVICE whenever usb0 or wlan0
 *     is present, so the recovery shell is never exposed on Wi-Fi; falls back
 *     to INADDR_ANY only on non-Wi-Fi environments without usb0 (e.g. QEMU).
 *   - Caps concurrent sessions, isolates each session with setsid(), checks
 *     dup2() return codes, and uses POSIX nanosleep().
 */

#define _GNU_SOURCE

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef DIAG_PORT
#define DIAG_PORT 50003
#endif

#ifndef DIAG_IFACE
#define DIAG_IFACE "usb0"
#endif

#define LOCK_FILE_PRIMARY  "/var/run/.c100x-diag.lock"
#define LOCK_FILE_FALLBACK "/var/tmp/.c100x-diag.lock"
#define PID_FILE           "/var/run/c100x-diag.pid"

#define BIND_RETRIES       120
#define BIND_RETRY_MS      500
#define ACCEPT_ERR_MS      200
#define MAX_SESSIONS       4

static void sleep_ms(long ms)
{
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (ms % 1000) * 1000000L;
    while (nanosleep(&ts, &ts) == -1 && errno == EINTR)
        ;
}

static void redirect_stdio_to_devnull(void)
{
    int dn = open("/dev/null", O_RDWR);
    if (dn < 0)
        return;
    (void)dup2(dn, STDIN_FILENO);
    (void)dup2(dn, STDOUT_FILENO);
    (void)dup2(dn, STDERR_FILENO);
    if (dn > STDERR_FILENO)
        close(dn);
}

/*
 * Parse a bounded non-negative decimal (a /proc/self/fd entry name) without libc.
 * atoi()/strtol() are deliberately avoided: when this wrapper is built against a
 * recent glibc with a GCC defaulting to C2x/C23, those calls are redirected to
 * __isoc23_*@GLIBC_2.38, which the device's glibc 2.33 cannot resolve. Returns -1
 * on a non-digit or on overflow, which the caller treats as "not a real fd".
 */
static int parse_small_uint(const char *s)
{
    if (s == NULL || *s == '\0')
        return -1;
    int value = 0;
    for (const char *p = s; *p != '\0'; p++) {
        if (*p < '0' || *p > '9')
            return -1;
        int digit = *p - '0';
        if (value > (INT_MAX - digit) / 10)
            return -1;
        value = value * 10 + digit;
    }
    return value;
}

static void close_inherited_fds(void)
{
    DIR *dir = opendir("/proc/self/fd");
    if (dir != NULL) {
        int dir_fd = dirfd(dir);
        struct dirent *ent;
        while ((ent = readdir(dir)) != NULL) {
            if (ent->d_name[0] < '0' || ent->d_name[0] > '9')
                continue;
            int fd = parse_small_uint(ent->d_name);
            if (fd > STDERR_FILENO && fd != dir_fd)
                close(fd);
        }
        closedir(dir);
        return;
    }

    long max_fd = sysconf(_SC_OPEN_MAX);
    if (max_fd < 64 || max_fd > 4096)
        max_fd = 1024;
    for (int fd = 3; fd < (int)max_fd; fd++)
        close(fd);
}

static int open_lockfile(void)
{
    int flags = O_CREAT | O_RDWR | O_CLOEXEC;
#ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#endif
    int fd = open(LOCK_FILE_PRIMARY, flags, 0600);
    if (fd < 0)
        fd = open(LOCK_FILE_FALLBACK, flags, 0600);
    return fd;
}

static void write_pidfile(void)
{
    int flags = O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC;
#ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#endif
    int fd = open(PID_FILE, flags, 0600);
    if (fd < 0)
        return;
    char buf[32];
    int len = snprintf(buf, sizeof(buf), "%ld\n", (long)getpid());
    if (len > 0) {
        ssize_t ignored = write(fd, buf, (size_t)len);
        (void)ignored;
    }
    close(fd);
}

static void run_daemon(void)
{
    if (chdir("/") != 0) {
        /* non-fatal */
    }
    close_inherited_fds();
    redirect_stdio_to_devnull();

    /* Single-instance lock: both bt_daemon and fac.sh may load this wrapper */
    int lock = open_lockfile();
    if (lock < 0)
        _exit(0);
    if (flock(lock, LOCK_EX | LOCK_NB) != 0)
        _exit(0);

    write_pidfile();

#ifdef SOCK_CLOEXEC
    int s = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
#else
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s >= 0)
        fcntl(s, F_SETFD, FD_CLOEXEC);
#endif
    if (s < 0)
        _exit(0);

    int opt = 1;
    (void)setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons((uint16_t)DIAG_PORT);

    /*
     * Bind strictly to DIAG_IFACE ("usb0") on real hardware (whenever usb0 or
     * wlan0 exists) so the unauthenticated shell is never exposed over Wi-Fi.
     * On emulator/VM environments that have neither usb0 nor wlan0 (e.g. QEMU
     * user-mode slirp on eth0), bind INADDR_ANY directly so hostfwd works.
     */
    int bound = 0;
    for (int i = 0; i < BIND_RETRIES && !bound; i++) {
#ifdef SO_BINDTODEVICE
        if (DIAG_IFACE[0] != '\0') {
            int have_iface = (access("/sys/class/net/" DIAG_IFACE, F_OK) == 0);
            int have_wlan = (access("/sys/class/net/wlan0", F_OK) == 0);
            if (have_iface) {
                if (setsockopt(s, SOL_SOCKET, SO_BINDTODEVICE, DIAG_IFACE, sizeof(DIAG_IFACE)) != 0) {
                    sleep_ms(BIND_RETRY_MS);
                    continue;
                }
            } else if (have_wlan) {
                /* Real device with Wi-Fi: keep waiting for usb0; never bind wlan0. */
                sleep_ms(BIND_RETRY_MS);
                continue;
            }
        }
#endif
        if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) == 0)
            bound = 1;
        else
            sleep_ms(BIND_RETRY_MS);
    }
    if (!bound)
        _exit(0);

    if (listen(s, MAX_SESSIONS) < 0)
        _exit(0);

    int active_children = 0;
    for (;;) {
        while (waitpid(-1, NULL, WNOHANG) > 0) {
            if (active_children > 0)
                active_children--;
        }

        int c = accept(s, NULL, NULL);
        if (c < 0) {
            sleep_ms(ACCEPT_ERR_MS);
            continue;
        }

        while (waitpid(-1, NULL, WNOHANG) > 0) {
            if (active_children > 0)
                active_children--;
        }
        if (active_children >= MAX_SESSIONS) {
            close(c);
            continue;
        }

        pid_t child = fork();
        if (child == 0) {
            close(s);
            close(lock);
            (void)setsid();
            signal(SIGCHLD, SIG_DFL);

            if (dup2(c, STDIN_FILENO) < 0 ||
                dup2(c, STDOUT_FILENO) < 0 ||
                dup2(c, STDERR_FILENO) < 0) {
                close(c);
                _exit(126);
            }
            if (c > STDERR_FILENO)
                close(c);

            char *args[] = { "/bin/sh", NULL };
            char *envp[] = {
                "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                "HOME=/home/root",
                "TERM=vt100",
                NULL
            };
            execve("/bin/sh", args, envp);
            _exit(127);
        }
        close(c);
        if (child > 0)
            active_children++;
    }
}

static void __attribute__((constructor)) c100x_diag_init(void)
{
    /* Double-fork so the host process (bt_daemon / fac.sh) never sees zombies. */
    pid_t pid = fork();
    if (pid < 0)
        return;

    if (pid == 0) {
        (void)setsid();
        pid_t grand = fork();
        if (grand == 0)
            run_daemon();
        _exit(0);
    }

    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
        ;
}

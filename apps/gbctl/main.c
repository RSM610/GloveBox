/*
 * gbctl - the login and handover CLI (M11); see gbctl.h. Built only with
 * qcc.
 *
 * When the input is a terminal, terminal echo is off only while a secret
 * is typed. A signal that stops or ends gbctl in that window turns echo
 * back on first, and turns it off again if gbctl is continued. The input
 * is read unbuffered and the output written unbuffered, so no stdio buffer
 * keeps a PIN, a share or the recovery code. The recovery code goes to the
 * standard output only when that is a terminal (gbctl.h).
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>

#include "gbapp_qnx.h"
#include "gbctl.h"

static struct termios saved, quiet;
static volatile sig_atomic_t echo_is_off;

static void echo(void *ctx, bool on)
{
    (void)ctx;
    if (on) {
        (void)tcsetattr(STDIN_FILENO, TCSAFLUSH, &saved);
        echo_is_off = 0;
    } else if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &quiet) == 0) {
        echo_is_off = 1;
    }
}

static const int ending[] = {SIGINT, SIGTERM, SIGHUP, SIGQUIT};

/* SA_RESTART, where there is one: a stop and continue while a secret is
 * typed must not end the read with EINTR. QNX 8.0 has none ("not supported
 * yet" in its signal.h), so read_secret also retries a read that EINTR
 * ends. */
static void set_handler(int sig, void (*fn)(int))
{
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = fn;
#ifdef SA_RESTART
    sa.sa_flags = SA_RESTART;
#endif
    (void)sigemptyset(&sa.sa_mask);
    (void)sigaction(sig, &sa, NULL);
}

/* Installs fn unless the signal is ignored (for example under nohup). */
static void catch_signal(int sig, void (*fn)(int))
{
    struct sigaction old;
    if (sigaction(sig, NULL, &old) == 0 && old.sa_handler == SIG_IGN)
        return;
    set_handler(sig, fn);
}

/* Only async-signal-safe calls: tcsetattr, memset, sigemptyset, sigaction,
 * sigaddset, sigprocmask, raise. */
static void on_end(int sig)
{
    if (echo_is_off)
        (void)tcsetattr(STDIN_FILENO, TCSANOW, &saved);
    set_handler(sig, SIG_DFL);
    (void)raise(sig); /* delivered with the default action when this returns */
}

static void on_stop(int sig)
{
    const int was_off = echo_is_off;
    if (was_off)
        (void)tcsetattr(STDIN_FILENO, TCSANOW, &saved);
    set_handler(sig, SIG_DFL);
    sigset_t s;
    (void)sigemptyset(&s);
    (void)sigaddset(&s, sig);
    (void)sigprocmask(SIG_UNBLOCK, &s, NULL);
    (void)raise(sig); /* stops here; continues after SIGCONT */
    set_handler(sig, on_stop);
    if (was_off)
        (void)tcsetattr(STDIN_FILENO, TCSANOW, &quiet);
}

static void pause_s(void *ctx, unsigned sec)
{
    (void)ctx;
    (void)sleep(sec);
}

int main(int argc, char **argv)
{
    (void)setvbuf(stdin, NULL, _IONBF, 0);
    (void)setvbuf(stdout, NULL, _IONBF, 0);
    gbctl_io_t io = {stdin, stdout, stderr, NULL, false, NULL, NULL, pause_s};
    if (isatty(STDOUT_FILENO) == 1)
        io.code_out = stdout;
    if (isatty(STDIN_FILENO) == 1 && tcgetattr(STDIN_FILENO, &saved) == 0) {
        quiet = saved;
        quiet.c_lflag &= ~(tcflag_t)ECHO;
        io.prompt = true;
        io.echo = echo;
        for (size_t i = 0; i < sizeof ending / sizeof ending[0]; i++)
            catch_signal(ending[i], on_end);
        catch_signal(SIGTSTP, on_stop);
    }
    const gbapp_link_t link = gbapp_qnx_link();
    return gbctl_cli(argc - 1, argv + 1, &link, &io);
}

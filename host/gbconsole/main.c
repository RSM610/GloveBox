/*
 * main.c - gbconsole's terminal (H3): follows or replays the log, reads the
 * feed's status file, draws the screen. The model and the screen are in
 * gbconsole.c.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#define _DEFAULT_SOURCE /* SIGWINCH, TIOCGWINSZ */
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#include "gbconsole.h"

static volatile sig_atomic_t stop_now, resized;

static void on_signal(int sig)
{
    if (sig == SIGWINCH)
        resized = 1;
    else
        stop_now = 1;
}

static struct termios saved;
static bool raw_on;

static void term_restore(void)
{
    if (!raw_on)
        return;
    (void)fputs("\x1b[0m\x1b[?25h\x1b[?1049l", stdout);
    (void)fflush(stdout);
    (void)tcsetattr(STDIN_FILENO, TCSAFLUSH, &saved);
    raw_on = false;
}

static bool term_raw(void)
{
    if (tcgetattr(STDIN_FILENO, &saved) != 0)
        return false;
    struct termios t = saved;
    t.c_lflag &= (tcflag_t) ~(ICANON | ECHO); /* ISIG stays: ^C stops the console */
    t.c_cc[VMIN] = 0;
    t.c_cc[VTIME] = 0;
    if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &t) != 0)
        return false;
    raw_on = true;
    (void)fputs("\x1b[?1049h\x1b[?25l\x1b[2J", stdout);
    return true;
}

static void term_size(unsigned *rows, unsigned *cols)
{
    struct winsize ws;
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_row > 0 && ws.ws_col > 0) {
        *rows = ws.ws_row;
        *cols = ws.ws_col;
    } else {
        *rows = 24u;
        *cols = 80u;
    }
}

/* The status file's first line, if it changed since *seen (its mtime). */
static void read_status(gbcon_t *c, const char *path, struct timespec *seen)
{
    struct stat sb;
    if (path == NULL || stat(path, &sb) != 0)
        return;
    if (sb.st_mtim.tv_sec == seen->tv_sec && sb.st_mtim.tv_nsec == seen->tv_nsec)
        return;
    *seen = sb.st_mtim;
    const int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0)
        return;
    char line[256];
    const ssize_t n = read(fd, line, sizeof line - 1u);
    (void)close(fd);
    if (n < 0)
        return;
    line[n] = '\0';
    (void)gbcon_status(c, line, sb.st_mtim.tv_sec);
}

/* Records the verifier accepted, held for a replay. */
typedef struct {
    gb_event_t *e;
    size_t n, cap;
    bool oom;
} held_t;

static void hold(void *ctx, const gb_event_t *e)
{
    held_t *h = ctx;
    if (h->n == h->cap) {
        const size_t cap = h->cap == 0u ? 1024u : h->cap * 2u;
        gb_event_t *p = realloc(h->e, cap * sizeof *p);
        if (p == NULL) {
            h->oom = true;
            return;
        }
        h->e = p;
        h->cap = cap;
    }
    h->e[h->n++] = *e;
}

static void feed(void *ctx, const gb_event_t *e)
{
    gbcon_feed(ctx, e);
}

static bool same_file(const char *path, dev_t dev, ino_t ino)
{
    struct stat sb;
    return lstat(path, &sb) == 0 && sb.st_dev == dev && sb.st_ino == ino;
}

/* Line-drawing borders only for a UTF-8 terminal: the first of LC_ALL,
 * LC_CTYPE and LANG that is set says what the terminal takes. */
static bool utf8_locale(void)
{
    static const char *const vars[] = {"LC_ALL", "LC_CTYPE", "LANG"};
    for (size_t i = 0; i < sizeof vars / sizeof vars[0]; i++) {
        const char *v = getenv(vars[i]);
        if (v != NULL && v[0] != '\0')
            return strstr(v, "UTF-8") != NULL || strstr(v, "utf8") != NULL ||
                   strstr(v, "utf-8") != NULL || strstr(v, "UTF8") != NULL;
    }
    return false;
}

static uint64_t mono_ms(void)
{
    struct timespec ts;
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

/* Keys waiting on stdin, or the wait running out. False: quit. */
static bool keys(int wait_ms, bool *all, bool *dirty)
{
    struct pollfd p = {STDIN_FILENO, POLLIN, 0};
    if (poll(&p, 1, wait_ms) <= 0)
        return stop_now == 0;
    char k[16];
    const ssize_t n = read(STDIN_FILENO, k, sizeof k);
    for (ssize_t i = 0; i < n; i++) {
        if (k[i] == 'q' || k[i] == 'Q')
            return false;
        if (k[i] == 'a' || k[i] == 'A') {
            *all = !*all;
            *dirty = true;
        }
    }
    return stop_now == 0;
}

int main(int argc, char *argv[])
{
    gbcon_opts_t o;
    int rc = gbcon_parse(argc, argv, &o, stderr);
    if (rc != 0)
        return rc;
    gbcon_t *c = malloc(sizeof *c);
    if (c == NULL)
        return GBV_USAGE;
    gbcon_init(c, &o);

    gbv_opts_t vo;
    memset(&vo, 0, sizeof vo);
    vo.log = o.log;
    vo.have_fp = o.have_fp;
    memcpy(vo.fp, o.fp, sizeof vo.fp);
    vo.unpinned = o.unpinned;
    gbv_t g;
    if (gbv_begin(&g, &vo) != GB_OK) {
        (void)fputs("gbconsole: cannot start the verifier\n", stderr);
        free(c);
        return GBV_USAGE;
    }
    const int fd = open(o.log, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    struct stat sb;
    if (fd < 0 || fstat(fd, &sb) != 0 || !S_ISREG(sb.st_mode)) {
        (void)fprintf(stderr, "gbconsole: cannot read %s as a regular file\n", o.log);
        if (fd >= 0)
            (void)close(fd);
        free(c);
        return GBV_USAGE;
    }
    g.dev = sb.st_dev; /* follow: the path must keep naming this file */
    g.ino = sb.st_ino;
    struct timespec status_seen = {0, 0};

    if (o.once) {
        /* a record still being written at the end (a live copy) is left
         * out, as when following; gbverify checks a finished copy whole */
        gb_status_t st = gbv_step(&g, fd, true, feed, c);
        (void)close(fd);
        if (st != GB_OK) {
            (void)fprintf(stderr, "gbconsole: read error on %s\n", o.log);
            free(c);
            return GBV_USAGE;
        }
        gbv_end(&g);
        gbcon_verdict(c, &g);
        read_status(c, o.status, &status_seen);
        gbcon_render(c, stdout, o.rows, o.cols, false, time(NULL), 0u);
        rc = gbv_clean(&g) ? GBV_OK : GBV_FAULT;
        free(c);
        return fflush(stdout) == 0 ? rc : GBV_USAGE;
    }

    if (!isatty(STDIN_FILENO) || !isatty(STDOUT_FILENO)) {
        (void)fputs("gbconsole: needs a terminal (use -1 for one plain frame)\n", stderr);
        (void)close(fd);
        free(c);
        return GBV_USAGE;
    }
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_signal;
    (void)sigemptyset(&sa.sa_mask);
    if (sigaction(SIGINT, &sa, NULL) != 0 || sigaction(SIGTERM, &sa, NULL) != 0 ||
        sigaction(SIGWINCH, &sa, NULL) != 0 || !term_raw()) {
        (void)fputs("gbconsole: cannot set up the terminal\n", stderr);
        (void)close(fd);
        free(c);
        return GBV_USAGE;
    }
    (void)atexit(term_restore);

    held_t h = {NULL, 0, 0, false};
    size_t next = 0;
    if (o.speed != 0u) {
        /* replay: verify the whole log now, show it at its own pace; a
         * fault shows when the replay reaches it */
        const gb_status_t st = gbv_step(&g, fd, false, hold, &h);
        gbv_end(&g);
        if (st != GB_OK || h.oom) {
            term_restore();
            (void)fprintf(stderr, "gbconsole: cannot %s %s\n", h.oom ? "hold" : "read", o.log);
            (void)close(fd);
            free(h.e);
            free(c);
            return GBV_USAGE;
        }
    }

    unsigned rows, cols;
    term_size(&rows, &cols);
    const unsigned style = GBCON_COLOR | (utf8_locale() ? GBCON_UTF8 : 0u);
    bool all = false, dirty = true, verdict_shown = false;
    uint64_t last_draw = 0, due = mono_ms();
    for (;;) {
        if (o.speed == 0u) {
            const uint64_t before = g.v.records;
            const gb_status_t st = gbv_step(&g, fd, true, feed, c);
            if (st != GB_OK)
                break;
            if (gbv_clean(&g) && !same_file(o.log, g.dev, g.ino))
                g.problem = GBV_REPLACED;
            if (g.v.records != before || !gbv_clean(&g))
                dirty = true;
            gbcon_verdict(c, &g);
        } else {
            /* release the records whose time has come: the gap between
             * records, divided by the speed, at most 2 s (boots restart the
             * clock) */
            const uint64_t now = mono_ms();
            while (next < h.n && now >= due) {
                gbcon_feed(c, &h.e[next]);
                dirty = true;
                if (++next < h.n) {
                    const uint64_t a = h.e[next - 1u].time_ns, b = h.e[next].time_ns;
                    uint64_t gap = b > a ? (b - a) / 1000000u / o.speed : 0u;
                    due += gap < 2000u ? gap : 2000u;
                }
            }
            if (next == h.n && !verdict_shown) {
                gbcon_verdict(c, &g);
                verdict_shown = dirty = true;
            }
        }
        read_status(c, o.status, &status_seen);
        if (resized) {
            resized = 0;
            term_size(&rows, &cols);
            (void)fputs("\x1b[2J", stdout);
            dirty = true;
        }
        const uint64_t now = mono_ms();
        if (dirty || now - last_draw >= 1000u) { /* ages on the screen move each second */
            gbcon_render(c, stdout, rows, cols, all, time(NULL), style);
            (void)fflush(stdout);
            last_draw = now;
            dirty = false;
        }
        int wait = (int)o.poll_ms;
        if (o.speed != 0u && next < h.n)
            wait = due > now ? (int)(due - now < 100u ? due - now : 100u) : 0;
        if (!keys(wait, &all, &dirty))
            break;
    }
    term_restore();
    (void)close(fd);
    free(h.e);
    if (o.speed == 0u)
        gbcon_verdict(c, &g);
    rc = c->fault ? GBV_FAULT : GBV_OK;
    if (c->fault)
        (void)fprintf(stdout, "gbconsole: FAULT %s\n", c->fault_text);
    else
        (void)fprintf(stdout, "gbconsole: OK %llu records verified\n",
                      (unsigned long long)c->records);
    free(c);
    return rc;
}

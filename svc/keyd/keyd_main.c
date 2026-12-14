/*
 * keyd_main.c - keyd's QNX side (M4; tab 4): the keystore partition, the
 * resource manager for /dev/keyd, vaultd's admin channel and the event
 * reports. Built only with qcc (svc/keyd/keyd.mk). The logic is in
 * keyd_core.c and keystore.c, host-tested (UT-M4-01..04); the shared
 * serve path and report queue are libgbsvc (UT-M3-03).
 *
 *   keyd -k <keystore partition> -i <device identity file> -s <state dir>
 *        [-X <export file>]   (test builds with GB_DEBUG_EXPORT only)
 *
 * Threads:
 *   S1  keyd_ch_t  /dev/keyd (the UI)
 *   R1  reports    the report queue (gbsvc_qnx.h)
 * Every call into the core holds g_core_lock, including its calls to
 * vaultd (vaultd never calls keyd, so this cannot wait in a circle). A
 * report is only queued under it.
 *
 * keyd has no timer of its own: lockouts are times the core compares on
 * each command, and a vault lock still owed from the start is retried on
 * each command (keyd_t.lock_owed).
 *
 * The keystore partition is opened by ks_file_open() (block device, or a
 * regular file with one link, keyd's own, mode 0600, never through a link).
 * A login runs scrypt with up to 256 MiB (GBC_KDF_MAX_MEM), one at a time.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "gbsvc_qnx.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <openssl/crypto.h>

#include "keyd.h"
#ifdef GB_DEBUG_EXPORT
#include "keyd_export.h"
#endif

static keyd_t g_core; /* g_core_lock */
static pthread_mutex_t g_core_lock = PTHREAD_MUTEX_INITIALIZER;
static gbsvc_stats_t g_stats;     /* g_core_lock */
static const gbsvc_call_t *g_cur; /* g_core_lock: the devctl being served */
static gbq_reports_t g_reports;
static gbq_client_t g_vault = GBQ_CLIENT("/dev/vault/admin"); /* g_core_lock */

#ifdef GB_DEBUG_EXPORT
static const char *g_export; /* g_core_lock; NULL: no export */

/* S2 only (keyd_export.h): after the start and every command. */
static void debug_export(void)
{
    if (g_export == NULL)
        return;
    const gb_status_t st = keyd_export(&g_core.env.ks, g_export);
    if (st != GB_OK)
        (void)fprintf(stderr, "keyd: debug export to %s failed (status %u)\n", g_export,
                      (unsigned)st);
}
#else
static void debug_export(void) {}
#endif

/* How long an exit waits for the report queue to empty: two periods */
#define KEYD_DRAIN_NS (2u * GB_PERIOD_NS)

/* ---- vaultd's admin channel (tab 3 B0-B4) ---- */

static gb_status_t vault_call(uint8_t sub, gb_msg_t *req, gb_erase_rep_t *erase)
{
    static gb_msg_t rep; /* g_core_lock */
    const gb_status_t st = gbq_call(&g_vault, sub, req, &rep);
    OPENSSL_cleanse(req, sizeof *req); /* it may hold a vault key */
    if (erase != NULL)
        *erase = rep.u.erase_rep;
    OPENSSL_cleanse(&rep, sizeof rep);
    return st;
}

static gb_status_t vkey_call(uint8_t sub, gb_driver_id_t d, const gb_key_t *vkey, uint32_t flags)
{
    static gb_msg_t req; /* g_core_lock */
    if (vkey->len > sizeof req.u.vkey_req.vkey)
        return GB_EINVAL;
    (void)gbp_init(&req, GB_MT_VKEY_REQ);
    req.u.vkey_req.driver = d;
    req.u.vkey_req.flags = flags;
    req.u.vkey_req.key_len = (uint32_t)vkey->len;
    memcpy(req.u.vkey_req.vkey, vkey->b, vkey->len);
    return vault_call(sub, &req, NULL);
}

static gb_status_t v_create(void *ctx, gb_driver_id_t d, const gb_key_t *vkey)
{
    (void)ctx;
    return vkey_call(GB_SUB_VAULT_CREATE, d, vkey, 0u);
}

static gb_status_t v_unlock(void *ctx, gb_driver_id_t d, const gb_key_t *vkey, uint32_t flags)
{
    (void)ctx;
    return vkey_call(GB_SUB_VAULT_UNLOCK, d, vkey, flags);
}

static gb_status_t v_lock(void *ctx, gb_driver_id_t d)
{
    (void)ctx;
    static gb_msg_t req; /* g_core_lock */
    (void)gbp_init(&req, GB_MT_DRIVER_REQ);
    req.u.driver_req.driver = d;
    return vault_call(GB_SUB_VAULT_LOCK, &req, NULL);
}

/* A start that stops before keyd_init (which locks every vault itself)
 * still locks them: vaultd may have one open from before this start. */
static void lock_every_vault(void)
{
    gbq_lock(&g_core_lock);
    for (gb_driver_id_t d = 1; d <= GB_MAX_DRIVERS; d++)
        (void)v_lock(NULL, d);
    gbq_unlock(&g_core_lock);
}

static gb_status_t v_destroy(void *ctx, gb_driver_id_t d, gb_erase_rep_t *rep)
{
    (void)ctx;
    static gb_msg_t req; /* g_core_lock */
    (void)gbp_init(&req, GB_MT_DRIVER_REQ);
    req.u.driver_req.driver = d;
    return vault_call(GB_SUB_VAULT_DESTROY, &req, rep);
}

static gb_status_t v_destroy_all(void *ctx, gb_erase_rep_t *rep)
{
    (void)ctx;
    static gb_msg_t req; /* g_core_lock */
    (void)gbp_init(&req, GB_MT_EMPTY_REQ);
    return vault_call(GB_SUB_VAULT_DESTROY_ALL, &req, rep);
}

/* ---- reports ---- */

static void core_report(void *ctx, uint32_t type, uint32_t sev, gb_driver_id_t d,
                        const char *detail)
{
    (void)ctx;
    gbq_report(&g_reports, type, sev, g_cur, d, detail);
}

/* Step 3 or later refusals on /dev/keyd (tab 3). */
static void refused(void *ctx, const gbsvc_call_t *c, const char *what)
{
    (void)ctx;
    gbq_report(&g_reports, EV_SECPOL_DENY, SEV_MEDIUM, c, 0, what);
}

static uint64_t now_s(void *ctx)
{
    (void)ctx;
    return gbq_now_ns() / 1000000000u;
}

/* ---- the resource manager ---- */

static gb_status_t handle(void *ctx, const gbsvc_call_t *c, gb_msg_t *req, gb_msg_t *rep)
{
    (void)ctx;
    g_cur = c;
    const gb_status_t st = keyd_handle(&g_core, c->sub, req, rep);
    g_cur = NULL;
    debug_export();
    return st;
}

static iofunc_attr_t g_attr;
static gbq_route_t g_route;

static int io_devctl(resmgr_context_t *ctp, io_devctl_t *msg, iofunc_ocb_t *ocb)
{
    if (ocb->attr != &g_attr)
        return ENOTTY;
    return gbq_devctl(ctp, msg, ocb, &g_route);
}

/* ---- start ---- */

typedef struct {
    const char *keystore, *identity, *state, *export_path;
} args_t;

static bool parse_args(int argc, char **argv, args_t *a)
{
    memset(a, 0, sizeof *a);
    int o;
#ifdef GB_DEBUG_EXPORT
    static const char OPTS[] = "k:i:s:X:";
#else
    static const char OPTS[] = "k:i:s:";
#endif
    while ((o = getopt(argc, argv, OPTS)) != -1) {
        switch (o) {
        case 'k':
            a->keystore = optarg;
            break;
        case 'i':
            a->identity = optarg;
            break;
        case 's':
            a->state = optarg;
            break;
        case 'X':
            a->export_path = optarg;
            break;
        default:
            return false;
        }
    }
    return optind == argc && a->keystore != NULL && a->identity != NULL && a->state != NULL;
}

int main(int argc, char **argv)
{
    gbq_init("keyd");
    args_t args;
    if (!parse_args(argc, argv, &args)) {
        (void)fputs("usage: keyd -k <keystore partition> -i <identity file> -s <state dir>\n",
                    stderr);
        return 2;
    }
    uint8_t device_id[GBSVC_DEVICE_ID_LEN];
    uint32_t epoch = 0, boot = 0;
    gb_status_t st = gbsvc_identity_load(args.identity, device_id, &epoch);
    if (st != GB_OK) {
        (void)fprintf(stderr, "keyd: identity %s refused (status %u)\n", args.identity,
                      (unsigned)st);
        lock_every_vault();
        return 1;
    }
    st = gbsvc_count_next(args.state, "boot", &boot);
    if (st != GB_OK) {
        (void)fprintf(stderr, "keyd: boot counter in %s refused (status %u)\n", args.state,
                      (unsigned)st);
        lock_every_vault();
        return 1;
    }
    static ks_file_t ks;
    st = ks_file_open(&ks, args.keystore, false);
    if (st != GB_OK) {
        (void)fprintf(stderr, "keyd: keystore %s refused (status %u)\n", args.keystore,
                      (unsigned)st);
        lock_every_vault();
        return 1;
    }

    const sigset_t sigs = gbq_block_signals();
    gbq_reports_start(&g_reports, GB_SRC_KEYD, boot);

    keyd_env_t env;
    memset(&env, 0, sizeof env);
    env.ks = ks_file_backend(&ks);
    env.vault = (keyd_vault_ops_t){v_create, v_unlock, v_lock, v_destroy, v_destroy_all, NULL};
    env.events = (keyd_report_ops_t){core_report, NULL};
    env.now_s = now_s;
    env.scrypt = GBC_SCRYPT_DEFAULT;
    env.vkey_len = GBC_KEY_LEN;
    /* The epoch in erase certificates (vaultd reads the identity file) must
     * be the keystore's: keyd_init refuses any other (GB_EVERSION) before it
     * writes anything, and keyd stops rather than certify the wrong one. */
    env.epoch = epoch;
    gbq_lock(&g_core_lock);
    st = keyd_init(&g_core, &env); /* every vault locked first */
#ifdef GB_DEBUG_EXPORT
    g_export = args.export_path;
    if (g_export != NULL)
        (void)fprintf(stderr, "keyd: %s; exporting to %s\n", KEYD_EXPORT_BANNER + 2, g_export);
#endif
    debug_export();
    gbq_unlock(&g_core_lock);
    if (st != GB_OK) {
        (void)fprintf(stderr, "keyd: start refused (status %u%s)\n", (unsigned)st,
                      st == GB_EVERSION ? ", keystore epoch not the identity file's" : "");
        gbq_lock(&g_core_lock);
        keyd_shutdown(&g_core);
        gbq_reports_drain(&g_reports, KEYD_DRAIN_NS);
        _exit(1);
    }

    static resmgr_connect_funcs_t cf;
    static resmgr_io_funcs_t iof;
    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &cf, _RESMGR_IO_NFUNCS, &iof);
    iof.devctl = io_devctl;
    dispatch_t *dpp = dispatch_create();
    if (dpp == NULL)
        gbq_fatal("dispatch_create", errno);
    g_route.path = GB_PATH_KEYD;
    g_route.handle = handle;
    g_route.refused = refused;
    g_route.lock = &g_core_lock;
    g_route.stats = &g_stats;
    const int e = gbq_attach(dpp, "/dev/keyd", &g_attr, &cf, &iof);
    if (e != 0)
        gbq_fatal("secpol_resmgr_attach", e);
    gbq_start_thread(gbq_serve_thread, dpp, SCHED_OTHER, 0, "S1 keyd_ch_t");

    (void)gbq_wait_signal(&sigs);
    gbq_lock(&g_core_lock);
    keyd_shutdown(&g_core); /* every secret in memory wiped */
    gbq_reports_drain(&g_reports, KEYD_DRAIN_NS);
    _exit(0);
}

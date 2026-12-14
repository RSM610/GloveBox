/*
 * vaultd_main.c - vaultd's QNX side (M5; tab 4): the Power-Safe encryption
 * domains (S1), the resource manager for /dev/vault/admin and
 * /dev/vault/<class>, the per-class permission check, erase certificates
 * from auditd, the event reports, and the watchdog tick. Built only with
 * qcc (svc/vaultd/vaultd.mk). The logic is in vaultd_core.c and
 * vault_store.c, host-tested (UT-M5-01..04); the shared serve path and
 * report queue are libgbsvc (UT-M3-03).
 *
 *   vaultd -r <vault dir> -m <vault partition mountpoint> -s <state dir>
 *          -i <device identity file>
 *
 * Threads:
 *   S1  vault_admin_ch_t  /dev/vault/admin (keyd, sentryd)
 *   S2  vault_data_ch_t   /dev/vault/<class> (apps)
 *   T1  tick              vaultd_tick() every period P (watchdog, retries)
 *   R1  reports           the report queue (gbsvc_qnx.h)
 * Every call into the core holds g_core_lock. A report is only queued
 * under it: R1 sends it without the lock, because sentryd calls vaultd
 * while it holds its own lock.
 *
 * QNX facts used, all from the QNX 8.0 library reference unless marked:
 *  - fs_crypto_check(), fs_crypto_domain_key_size(),
 *    fs_crypto_domain_add() (state 0: unlocked; FS_CRYPTO_TYPE_XTS),
 *    fs_crypto_domain_unlock() (FS_CRYPTO_REPLY_BAD_KEY for a wrong key),
 *    fs_crypto_domain_hard_lock() with FS_CRYPTO_HARD_LOCK_ACTION_ENFORCE,
 *    fs_crypto_domain_remove(), fs_crypto_file_set_domain() on an empty
 *    directory. Each returns EOK or an errno and says more in *preply.
 *    libfscrypto.
 *  - domain numbers 0..119; 0 is never encrypted and never used here.
 *  - seen on the QNX 8.0 target (round 4, S1-5 to S1-12, with fsencrypt):
 *    the flag in <sys/fs_crypto.h> is FS_CRYPTO_HARD_LOCK_ACTION_ENFORCE;
 *    a hard lock of a domain that does not exist replies NOENTRY; a
 *    hard-locked domain unlocks again with its key and holds against root
 *    until then; a locked domain can be removed; an XTS domain takes a
 *    64-byte key (fsencrypt key files); on a partition mounted without
 *    crypto=enable, fsencrypt's check says "No support" and a domain
 *    create fails with ENOTSUP. dom_check() takes anything but SUPPORTED
 *    from fs_crypto_check() as no encryption, and the start is refused.
 *  - adding and removing a domain needs the group that owns the
 *    mountpoint: vaultd's user is in it (verify in spike).
 *  - secpol_check_permission() on &ctp->info, the object being vaultd's own
 *    type: spike S2 (s2probe.c).
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "gbsvc_qnx.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <fs_crypto_api.h>
#include <sys/fs_crypto.h>

#include <openssl/crypto.h>

#include "vaultd.h"

/* ---- state, with the lock that guards it ---- */

static vaultd_t g_core; /* g_core_lock */
static pthread_mutex_t g_core_lock = PTHREAD_MUTEX_INITIALIZER;
static gbsvc_stats_t g_stats;     /* g_core_lock */
static const gbsvc_call_t *g_cur; /* g_core_lock: the devctl being served */
static gbq_reports_t g_reports;
static gbq_client_t g_audit = GBQ_CLIENT("/dev/audit"); /* g_core_lock */

static const char *g_mnt; /* the vault partition's mountpoint */

/* How long an exit waits for the report queue to empty: two periods */
#define VAULTD_DRAIN_NS (2u * GB_PERIOD_NS)
static uint32_t g_self_type;

/* ---- encryption domains (S1) ---- */

static gb_status_t dom_check(void *ctx)
{
    (void)ctx;
    int reply = FS_CRYPTO_REPLY_INVALID;
    const int r = fs_crypto_check(g_mnt, &reply);
    if (r != EOK)
        return GB_EBUSY;
    return reply == FS_CRYPTO_REPLY_SUPPORTED ? GB_OK : GB_ECRYPTO;
}

static size_t dom_key_size(void *ctx)
{
    (void)ctx;
    /* QNX 8.0 gives the size in bits (512 for AES-256-XTS). A size that is
     * not whole bytes is 0, which vaultd_init() refuses. */
    const int bits = fs_crypto_domain_key_size();
    return bits > 0 && bits % 8 == 0 ? (size_t)bits / 8u : 0u;
}

static gb_status_t dom_add(void *ctx, gb_driver_id_t d, const gb_key_t *master)
{
    (void)ctx;
    int reply = FS_CRYPTO_REPLY_INVALID;
    const int r = fs_crypto_domain_add(g_mnt, (int)d, FS_CRYPTO_TYPE_XTS, 0, (int)master->len,
                                       master->b, &reply);
    if (reply == FS_CRYPTO_REPLY_DOMAIN_EXISTS)
        return GB_EBUSY;
    if (reply == FS_CRYPTO_REPLY_READONLY || reply == FS_CRYPTO_REPLY_UNKNOWN_TYPE)
        return GB_ECRYPTO; /* will not change by trying again */
    return r == EOK && reply == FS_CRYPTO_REPLY_COMPLETE ? GB_OK : GB_EBUSY;
}

static gb_status_t dom_assign(void *ctx, gb_driver_id_t d, const char *dir)
{
    (void)ctx;
    int reply = FS_CRYPTO_REPLY_INVALID;
    const int r = fs_crypto_file_set_domain(dir, (int)d, &reply);
    /* ALREADY: the directory is in this domain already (the reply names
     * the domain given, not any domain) */
    return r == EOK && (reply == FS_CRYPTO_REPLY_COMPLETE || reply == FS_CRYPTO_REPLY_ALREADY)
               ? GB_OK
               : GB_EBUSY;
}

static gb_status_t dom_unlock(void *ctx, gb_driver_id_t d, const gb_key_t *master)
{
    (void)ctx;
    int reply = FS_CRYPTO_REPLY_INVALID;
    const int r = fs_crypto_domain_unlock(g_mnt, (int)d, (int)master->len, master->b, &reply);
    if (reply == FS_CRYPTO_REPLY_BAD_KEY)
        return GB_ECRYPTO;
    if (reply == FS_CRYPTO_REPLY_UNKNOWN_DOMAIN)
        return GB_ENOENT;
    if (reply == FS_CRYPTO_REPLY_UNKNOWN_TYPE)
        return GB_ECRYPTO;
    return r == EOK && (reply == FS_CRYPTO_REPLY_COMPLETE || reply == FS_CRYPTO_REPLY_ALREADY)
               ? GB_OK
               : GB_EBUSY;
}

static gb_status_t dom_lock(void *ctx, gb_driver_id_t d)
{
    (void)ctx;
    int reply = FS_CRYPTO_REPLY_INVALID;
    const int r =
        fs_crypto_domain_hard_lock(g_mnt, (int)d, &reply, FS_CRYPTO_HARD_LOCK_ACTION_ENFORCE);
    if (r == EOK && (reply == FS_CRYPTO_REPLY_COMPLETE || reply == FS_CRYPTO_REPLY_ALREADY ||
                     reply == FS_CRYPTO_REPLY_NOENTRY))
        return GB_OK;
    /* QNX 8.0: a hard lock of a domain that is already locked fails with
     * EINVAL and reply 0, not ALREADY (checked on the target, Dec 9). Its
     * state then says whether it is locked; only LOCKED counts as done. */
    int state = FS_CRYPTO_REPLY_INVALID;
    return fs_crypto_domain_query(g_mnt, (int)d, &state) == EOK && state == FS_CRYPTO_REPLY_LOCKED
               ? GB_OK
               : GB_EBUSY;
}

static gb_status_t dom_remove(void *ctx, gb_driver_id_t d)
{
    (void)ctx;
    int reply = FS_CRYPTO_REPLY_INVALID;
    const int r = fs_crypto_domain_remove(g_mnt, (int)d, &reply);
    if (reply == FS_CRYPTO_REPLY_UNKNOWN_DOMAIN)
        return GB_ENOENT;
    if (r == EACCES)
        return GB_EPERM; /* not in the mountpoint's group: a setup fault */
    return r == EOK && reply == FS_CRYPTO_REPLY_COMPLETE ? GB_OK : GB_EBUSY;
}

/* ---- permissions (class "vault", tab 5) ---- */

static const char *const PERM_NAMES[] = {
    "contacts_read", "contacts_write", "nav_read",    "nav_write",  "devices_read",
    "devices_write", "prefs_read",     "prefs_write", "tokens_own",
};
#define NPERMS (sizeof PERM_NAMES / sizeof PERM_NAMES[0])
static const secpol_permission_t *g_perm[NPERMS];

/* Every permission the core can ask for is looked up once at start (strict:
 * a policy without them stops vaultd, as no data request could be
 * checked). The core's names are fixed, so an unknown one is refused. */
static bool perm_check(void *ctx, const vaultd_caller_t *caller, const char *perm)
{
    (void)ctx;
    resmgr_context_t *ctp = caller != NULL ? caller->handle : NULL;
    if (ctp == NULL || perm == NULL)
        return false;
    for (size_t i = 0; i < NPERMS; i++)
        if (strcmp(perm, PERM_NAMES[i]) == 0)
            return gbq_permitted(ctp, g_self_type, g_perm[i]);
    return false;
}

/* ---- auditd and the reports ---- */

static gb_status_t sign_cert(void *ctx, gb_erase_cert_t *cert)
{
    (void)ctx;
    gb_msg_t req, rep;
    (void)gbp_init(&req, GB_MT_ERASE_CERT);
    const gb_hdr_t h = req.u.h;
    req.u.erase_cert = *cert;
    req.u.erase_cert.h = h;
    const gb_status_t st = gbq_call(&g_audit, GB_SUB_AUDIT_SIGN_CERT, &req, &rep);
    if (st == GB_OK) {
        cert->seq = rep.u.erase_cert.seq;
        memcpy(cert->sig, rep.u.erase_cert.sig, sizeof cert->sig);
    }
    return st;
}

/* The core's reports name the caller of the devctl being served, if any
 * (R04, R05 read its pid, type and the devctl). */
static void core_report(void *ctx, uint32_t type, uint32_t sev, gb_driver_id_t d,
                        const char *detail)
{
    (void)ctx;
    gbq_report(&g_reports, type, sev, g_cur, d, detail);
}

/* gbsvc_serve's step 3 or later refusals: an access denied on a vault
 * path, so sentryd's R04 (data path) or R05 (admin path) can act. */
static void refused(void *ctx, const gbsvc_call_t *c, const char *what)
{
    (void)ctx;
    gbq_report(&g_reports, EV_VAULT_ACCESS_DENIED, SEV_MEDIUM, c, 0, what);
}

static uint64_t now_ms(void *ctx)
{
    (void)ctx;
    return gbq_now_ns() / 1000000u;
}

/* ---- the resource manager ---- */

static gb_status_t handle(void *ctx, const gbsvc_call_t *c, gb_msg_t *req, gb_msg_t *rep)
{
    (void)ctx;
    const vaultd_caller_t who = {c->sec_type, gbq_current_ctp()};
    g_cur = c;
    const gb_status_t st =
        vaultd_handle(&g_core, c->sub, c->path == GB_PATH_VAULT_DATA ? &who : NULL, req, rep);
    g_cur = NULL;
    return st;
}

/* Any type Glovebox does not name is an app on a data path (its classes are
 * the policy's grants); on the admin path it has no role and is refused. */
static enum gb_role role_of(const char *type, enum gb_path path)
{
    const enum gb_role r = gbrm_role_from_type(type);
    if (r == GB_ROLE_NONE && path == GB_PATH_VAULT_DATA && type != NULL && type[0] != '\0')
        return GB_ROLE_APP;
    return r;
}

static const char *const CLASS_PATH[GB_CLASS_COUNT + 1u] = {NULL,
                                                            "/dev/vault/contacts",
                                                            "/dev/vault/nav",
                                                            "/dev/vault/devices",
                                                            "/dev/vault/tokens",
                                                            "/dev/vault/prefs"};

static iofunc_attr_t g_attr_admin, g_attr_data[GB_CLASS_COUNT + 1u];
static gbq_route_t g_route_admin, g_route_data[GB_CLASS_COUNT + 1u];

static int io_devctl(resmgr_context_t *ctp, io_devctl_t *msg, iofunc_ocb_t *ocb)
{
    if (ocb->attr == &g_attr_admin)
        return gbq_devctl(ctp, msg, ocb, &g_route_admin);
    for (uint32_t c = 1; c <= GB_CLASS_COUNT; c++)
        if (ocb->attr == &g_attr_data[c])
            return gbq_devctl(ctp, msg, ocb, &g_route_data[c]);
    return ENOTTY;
}

static gbq_route_t route(enum gb_path path, uint32_t cls)
{
    gbq_route_t r;
    memset(&r, 0, sizeof r);
    r.path = path;
    r.path_cls = cls;
    r.role = role_of;
    r.handle = handle;
    r.refused = refused;
    r.lock = &g_core_lock;
    r.stats = &g_stats;
    return r;
}

static void *tick_thread(void *arg)
{
    (void)arg;
    const struct timespec period = {.tv_sec = (time_t)(GB_PERIOD_NS / 1000000000u),
                                    .tv_nsec = (long)(GB_PERIOD_NS % 1000000000u)};
    for (;;) {
        (void)nanosleep(&period, NULL);
        gbq_lock(&g_core_lock);
        vaultd_tick(&g_core);
        gbq_unlock(&g_core_lock);
    }
    return NULL;
}

/* ---- start ---- */

typedef struct {
    const char *root, *mnt, *state, *identity;
} args_t;

static bool parse_args(int argc, char **argv, args_t *a)
{
    memset(a, 0, sizeof *a);
    int o;
    while ((o = getopt(argc, argv, "r:m:s:i:")) != -1) {
        switch (o) {
        case 'r':
            a->root = optarg;
            break;
        case 'm':
            a->mnt = optarg;
            break;
        case 's':
            a->state = optarg;
            break;
        case 'i':
            a->identity = optarg;
            break;
        default:
            return false;
        }
    }
    return optind == argc && a->root != NULL && a->mnt != NULL && a->state != NULL &&
           a->identity != NULL;
}

int main(int argc, char **argv)
{
    gbq_init("vaultd");
    args_t args;
    if (!parse_args(argc, argv, &args)) {
        (void)fputs("usage: vaultd -r <vault dir> -m <mountpoint> -s <state dir> "
                    "-i <identity file>\n",
                    stderr);
        return 2;
    }
    g_mnt = args.mnt;
    /* A domain left unlocked by a crash is locked before any check below
     * can stop the start (vaultd_init locks them all again and counts the
     * failures); it needs only the mountpoint. */
    for (gb_driver_id_t d = 1; d <= GB_MAX_DRIVERS; d++)
        (void)dom_lock(NULL, d);

    static vaultd_env_t env;
    memset(&env, 0, sizeof env);
    gb_status_t st = gbsvc_identity_load(args.identity, env.device_id, &env.epoch);
    if (st != GB_OK) {
        (void)fprintf(stderr, "vaultd: identity %s refused (status %u)\n", args.identity,
                      (unsigned)st);
        return 1;
    }
    st = gbsvc_count_next(args.state, "boot", &env.boot);
    if (st != GB_OK) {
        (void)fprintf(stderr, "vaultd: boot counter in %s refused (status %u)\n", args.state,
                      (unsigned)st);
        return 1;
    }

    for (size_t i = 0; i < NPERMS; i++) {
        g_perm[i] = secpol_get_permission(NULL, "vault", PERM_NAMES[i], SECPOL_PERM_STRICT);
        if (g_perm[i] == NULL)
            gbq_fatal(PERM_NAMES[i], errno != 0 ? errno : ENOENT);
    }
    g_self_type = secpol_type_id();

    const sigset_t sigs = gbq_block_signals();
    gbq_reports_start(&g_reports, GB_SRC_VAULTD, env.boot);

    env.root = args.root;
    env.domain = (vaultd_domain_ops_t){dom_check,  dom_key_size, dom_add,    dom_assign,
                                       dom_unlock, dom_lock,     dom_remove, NULL};
    env.perm = (vaultd_perm_ops_t){perm_check, NULL};
    env.audit = (vaultd_audit_ops_t){sign_cert, NULL};
    env.events = (vaultd_report_ops_t){core_report, NULL};
    env.now_ms = now_ms;
    env.hb_period_ms = (uint32_t)(GB_PERIOD_NS / 1000000u);
    gbq_lock(&g_core_lock);
    st = vaultd_init(&g_core, &env); /* LOCKDOWN, every domain locked */
    gbq_unlock(&g_core_lock);
    OPENSSL_cleanse(&env, sizeof env);
    if (st != GB_OK) {
        /* the report (no encryption, a damaged store) is queued: give the
         * sender time to pass it on (what it cannot is counted on stderr),
         * then stop; the supervisor's restart limit is the alarm after that */
        (void)fprintf(stderr, "vaultd: start refused (status %u)\n", (unsigned)st);
        gbq_reports_drain(&g_reports, VAULTD_DRAIN_NS);
        return 1;
    }

    static resmgr_connect_funcs_t cf;
    static resmgr_io_funcs_t iof;
    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &cf, _RESMGR_IO_NFUNCS, &iof);
    iof.devctl = io_devctl;
    dispatch_t *dpp_admin = dispatch_create();
    dispatch_t *dpp_data = dispatch_create();
    if (dpp_admin == NULL || dpp_data == NULL)
        gbq_fatal("dispatch_create", errno);
    g_route_admin = route(GB_PATH_VAULT_ADMIN, 0);
    int e = gbq_attach(dpp_admin, "/dev/vault/admin", &g_attr_admin, &cf, &iof);
    for (uint32_t c = 1; e == 0 && c <= GB_CLASS_COUNT; c++) {
        g_route_data[c] = route(GB_PATH_VAULT_DATA, c);
        e = gbq_attach(dpp_data, CLASS_PATH[c], &g_attr_data[c], &cf, &iof);
    }
    if (e != 0)
        gbq_fatal("secpol_resmgr_attach", e);

    gbq_start_thread(tick_thread, NULL, SCHED_OTHER, 0, "T1 tick");
    gbq_start_thread(gbq_serve_thread, dpp_admin, SCHED_OTHER, 0, "S1 vault_admin_ch_t");
    gbq_start_thread(gbq_serve_thread, dpp_data, SCHED_OTHER, 0, "S2 vault_data_ch_t");

    (void)gbq_wait_signal(&sigs);
    gbq_lock(&g_core_lock);
    vaultd_shutdown(&g_core); /* the open domain hard-locked, the key wiped */
    gbq_reports_drain(&g_reports, VAULTD_DRAIN_NS);
    _exit(0);
}

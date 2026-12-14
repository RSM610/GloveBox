# Glovebox architecture

This is how Glovebox is put together: what runs, who may talk to whom, where the keys come from, and what happens when something goes wrong. Each component's README has the full rules; this page links them.

## The picture

```mermaid
flowchart LR
    subgraph apps["Apps (each its own type and user)"]
        ui["gbctl<br/>ui_t · 122"]
        nav["navapp<br/>navapp_t · 120"]
        ph["phonesync<br/>phonesync_t · 121"]
        bad["downloaded app<br/>untrusted_app_t · 123"]
    end
    subgraph gb["Glovebox services (started by SLM)"]
        keyd["keyd<br/>keyd_t · 112<br/>/dev/keyd"]
        vaultd["vaultd<br/>vaultd_t · 111<br/>/dev/vault/*"]
        auditd["auditd<br/>auditd_t · 110<br/>/dev/audit"]
        sentryd["sentryd<br/>sentryd_t · 114<br/>/dev/sentry/*"]
        canaryd["canaryd<br/>canaryd_t · 113"]
    end
    kernel(["QNX kernel<br/>security policy + libsecpolev events"])
    ks[("keystore disk<br/>/dev/hd2, raw")]
    vault[("vault disk<br/>/dev/hd1, encrypted")]
    log[("system disk<br/>/data: audit log")]

    ui -- "login, enrol, handover" --> keyd
    nav -- "records" --> vaultd
    ph -- "records" --> vaultd
    keyd -- "unlock, lock, destroy" --> vaultd
    keyd --> ks
    vaultd --> vault
    sentryd -- "heartbeat, lockdown" --> vaultd
    canaryd -- "tick every 500 ms" --> sentryd
    kernel -- "every allow and deny" --> sentryd
    keyd -.->|reports| sentryd
    vaultd -.->|reports| sentryd
    sentryd -- "records" --> auditd
    auditd --> log
    bad -.->|refused| vaultd
```

- **Every arrow is a policy rule.** Each server path has its own channel type, and the security policy names which types may connect to it. The downloaded app's type may connect to vaultd's data channel. Its requests are then checked for a permission it does not hold, refused and reported.
- **Every request is checked twice.** First the shared checks (`lib/gbrm`): message shape, caller type, whether that type may send that command on that path. Then the service's own logic checks it again before using any field.
- **Every service runs as its own non-root user**, and refuses a state directory or device that is not its own with no group or other access. The two boot steps are the exception: gbmaint and gb-mount run as root, before the services, because they overwrite, format and mount the disks.

| Service | Job | Details |
|---|---|---|
| keyd | The keystore: enrolment, login, lost phone, driver removal, handover | [svc/keyd/README.md](svc/keyd/README.md) |
| vaultd | One vault per driver; the record commands apps use; LOCKDOWN | [svc/vaultd/README.md](svc/vaultd/README.md) |
| auditd | The signed, hash-chained security log; erase certificates | [svc/auditd/README.md](svc/auditd/README.md) |
| sentryd | The monitor: rules, responses, its own health | [svc/sentryd/README.md](svc/sentryd/README.md) |
| canaryd | The heartbeat that proves the monitor still sees events | [svc/canaryd/README.md](svc/canaryd/README.md) |
| gbmaint | The boot-time erase after a handover | [svc/gbmaint/README.md](svc/gbmaint/README.md) |

## Keys

No vault key is stored in the clear. Every key depends on the keystore's device secret and its epoch, and a handover replaces both.

```mermaid
flowchart TD
    pin["PIN (6–15 digits)"] --> kdf
    fob["key fob ID (when there is one)"] --> kdf
    share["phone share (256-bit)<br/>or recovery code"] --> kdf
    dev["device secret<br/>(keystore header)"] -- "salt, with driver id and kind" --> kdf
    kdf["scrypt"] --> kek["key-encryption key"]
    kek -- "AES-256-GCM unwrap<br/>(bound to driver, kind, epoch)" --> vkey["vault key (32 bytes)"]
    vkey -- "HKDF-SHA256" --> mk["encryption domain key<br/>(AES-256-XTS, Power-Safe)"]
    vkey -- "HKDF-SHA256" --> rk["record key<br/>(AES-256-GCM per record)"]
```

- **Two layers on disk.** Each driver's vault is its own Power-Safe encryption domain (AES-256-XTS). Inside it, each record is sealed again with AES-256-GCM, bound to its driver, class and file name, and record file names are keyed hashes. XTS has no integrity check; GCM makes a changed record an error, never data.
- **Two wrappers per driver.** The vault key is wrapped once for the phone share and once for the recovery code. A lost phone is replaced by logging in with the recovery code; the old share then opens nothing.
- **Guessing is limited.** A login attempt is counted on disk before it is tested. Every 5th failure locks the driver out: 30 s, doubling, up to 24 hours.
- **All cryptography is OpenSSL 3** behind one small library (`include/gbcrypto.h`). Nothing is home-made.

## A login, step by step

```mermaid
sequenceDiagram
    participant UI as gbctl (ui_t)
    participant K as keyd
    participant V as vaultd
    participant S as sentryd
    S->>V: heartbeat HEALTHY (every period)
    UI->>K: LOGIN driver, PIN, fob, share
    K->>K: count the attempt on disk, then derive and unwrap
    K->>V: lock the open vault (if another driver's)
    K->>V: UNLOCK driver, vault key
    V->>V: watchdog: heartbeat fresh and HEALTHY?
    V-->>K: unlocked
    K-->>UI: LOGIN result=ok
    Note over V: apps now reach this driver's records only,<br/>each request checked against the app's permissions
```

Only one vault is open at a time, and keyd locks the old one before it unlocks the new one. Logout and ignition-off are never refused: ignition-off locks every vault, logout that driver's vault, whether or not keyd thinks it open.

## The monitor

sentryd receives the kernel's security events through libsecpolev, plus reports from keyd and vaultd, and matches them against its rules:

| Level | Response |
|---|---|
| L0 | Log the event |
| L1 | Alert |
| L2 | Pause the app (SIGSTOP, resumed 5 s later) |
| L3 | Kill the app (SIGKILL) |
| L4 | Lock every vault (LOCKDOWN) |

L2 and L3 act only on app processes, never on a service, a platform process or sentryd itself. A response that is not taken is logged, saying why.

The 13 rules (R01–R14; R08, a crash rule, was dropped) cover refused abilities, trace grabs, refused path attaches, refused vault access, vault administration by anyone but keyd, unexpected processes, running untrusted code, a service dying, probing bursts, event floods, lost events, a silent canary and monitoring stopping. The full table is in [svc/sentryd/README.md](svc/sentryd/README.md).

**The monitor watches itself.** A monitor that has gone blind must not leave the vaults open:

- canaryd sends a tick every 500 ms. sentryd checks a permission on each tick, and the kernel event of that check proves the trace is alive. One missed period makes the monitor SUSPECT, two make it BLIND, and BLIND means L4. With canaryd's jitter and the trace's delivery time allowed for, BLIND comes at most 2.6 periods (1.3 s) after the last canary event (`svc/sentryd/README.md`).
- libsecpolev's drop counter changing means events were lost: L4, then sentryd lists every process started or ended in the gap.
- sentryd sends vaultd a heartbeat every period. vaultd enters LOCKDOWN on a BLIND or GAP heartbeat, or when no heartbeat has arrived for 3 periods. So a killed or hung sentryd also locks the vaults.
- sentryd starts as BLIND and must see 10 good periods before vaultd takes a login. LOCKDOWN ends only with a fresh login, after a fresh HEALTHY heartbeat.

## Handover: selling the car

```mermaid
sequenceDiagram
    participant UI as gbctl (owner)
    participant K as keyd
    participant V as vaultd
    participant A as auditd
    participant M as gbmaint (next boot)
    UI->>K: HANDOVER (owner's PIN and share)
    K->>V: DESTROY_ALL
    V->>V: lock, then remove each encryption domain (its key is gone)
    V->>A: sign an erase certificate per vault
    K->>K: keystore header: ERASE_PENDING (everything refused)
    Note over K,M: reboot
    M->>M: zero the whole vault and keystore partitions
    M->>M: new filesystem, new device secret, epoch + 1
    A->>A: log ERASE_DONE
```

- **Crypto-erase first, then block-level.** Removing a domain destroys its key. gbmaint then overwrites both raw partitions, below Power-Safe's copy-on-write, so no old block survives.
- **It resumes after a power cut.** gbmaint records each step before the next. Until it finishes, keyd finds an epoch that disagrees with the identity file and refuses everything.
- **The epoch** is bound into every wrapper and certificate, so nothing from before the handover opens anything after it.

## The audit log

- Every record has the next sequence number, the SHA-256 of the record before it and an Ed25519 signature. The signing key is made on the car and auditd never gives it out; record 1 carries the public key. It is a file, so root on the car can read it (JUDGE.md, "Limits").
- A signed anchor next to the log names the last record known to be on disk, so records cut off the end are caught too.
- **Off the car**, `gbverify` checks a copy against the key fingerprint the car reports (`gbctl audit-key`) and names the first bad record. With a state file (`gbverify -s`) it also catches an older log put back in place.
- Records come from sentryd (what it saw and did), keyd and vaultd (through sentryd, or straight to auditd while sentryd is down), and gbmaint's erase.

## Start-up and the image

```text
root-fs -> gbmaint -+-> gb-mount -+-> vaultd -> keyd -> canaryd -> sentryd
                    +-> auditd ---+
```

vaultd waits for both gb-mount and auditd.

- SLM starts the services in this order and restarts one that crashes (2 s backoff, at most 5 a minute). gbmaint runs first, so an erase finishes before any service sees the disks.
- **Fail closed:** an unprovisioned car mounts no vault, so vaultd and keyd never start. Every vaultd and keyd start locks every vault.
- **Pathtrust and noexec:** only the boot image is trusted, and every Glovebox binary is in it. What stops a dropped binary is `noexec` on `/data` in the release image; pathtrust alone does not stop an app that uses `posix_spawn` (`JUDGE.md`, "Limits").
- **The policy** is hand-written for Glovebox's own types and channels, plus rules learned with `secpolgenerate` and reviewed by hand. Test images add rules that let the root shell start programs as the apps, so a script can drive the scenarios. See [policy/README.md](policy/README.md) and [image/README.md](image/README.md).

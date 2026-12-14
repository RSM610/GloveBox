# keyd (M4, track 2)

Driver login, enrolment, phone and recovery wrappers (SR-30), handover (SR-33). Path `/dev/keyd`, type `keyd_t`. Interface: tab 3 v1.

| File | What |
| --- | --- |
| `keystore.h`, `keystore.c` | Raw-partition keystore: 512-byte slots, each with version, slot number, generation and SHA-256 check, kept twice (202 slots, 103,424 bytes). Slot 0 is the header (device secret, handover state, owner); slots 1 to 100 are drivers. |
| `keyd.h`, `keyd_core.c` | Command logic (validation step 6). vaultd and the event reporter are passed in as function tables, so the logic runs and is tested on the host. |
| `keyd_main.c` | The QNX side (QNX only): the keystore partition, the resource manager for `/dev/keyd`, vaultd's admin channel, the reports |
| `keyd.mk` | QNX build: `make -f svc/keyd/keyd.mk [ARCH=x86_64\|aarch64le]` |

Rules the code keeps:

- A login attempt is counted on disk before it is tested; if that write fails, nothing is tested.
- Every 5th failure locks the driver out: 30 s, doubling, 24 h cap. One counter per driver for the phone wrapper, the recovery code and owner commands. A restart never shortens a lockout.
- A switch locks the old vault before the new one is unlocked; if the lock fails, the unlock is never sent.
- The phone wrapper can be replaced once per recovery-code login.
- Handover: from the HANDOVER_STARTED marker on, every command is refused except HANDOVER, which only finishes the erase (a restart also finishes it). After it, everything is refused until the boot-time erase step. Finishing locks every vault before anything is erased, so an erase that stops part way leaves no vault open.
- While keyd runs, `KEYD_LOGOUT` and `KEYD_IGNITION_OFF` are never refused: in a handover, an erase pending or a keystore found damaged at run time they lock every vault. A keystore found damaged at start stops keyd instead (`keyd: start refused`), and SLM restarts it up to its limit. The start locks every vault before it reads the keystore, so a damaged keystore, a header that cannot be read or a keystore that cannot be opened at all still leaves no vault open.
- A login whose unlock gets no definite answer from vaultd (busy, or the reply lost) may have opened the vault anyway: keyd then owes a lock, and locks every vault before its next command. Ignition-off always locks every vault and records `IGNITION_OFF` only once vaultd has confirmed each lock.
- Every slot is stored twice. A store writes the copy that does not hold the newest version first, then the other, so a write cut off by power loss leaves the old or the new version whole and keyd keeps working; a finished store leaves both copies equal, so no older wrapper stays on the medium. Load takes the newest valid copy. Erasing a driver first writes an empty version to both copies, then zeroes both, so power lost part way never brings the driver back.
- A store that reports an error may still have landed in one copy, and what a read-back shows after a failed sync cannot be trusted, so keyd stores the old version again (a newer generation than the half-written one). The disk and memory then both hold the old version and the command fails. If that rollback fails too, keyd takes the outcome that is safe either way: a handover that may have begun is treated as begun (a retry or a restart finishes it); a first enrolment is undone, and a start that finds an owner whose slot is empty, with no driver enrolled, clears the owner record.
- Every start locks every vault first, before the keystore header is read: keyd cannot know which one vaultd still has open after a restart. Until vaultd confirms, every command but `KEYD_LIST` is refused with `GB_EBUSY`.
- The open vault's key is kept for the session. `KEYD_ENROL` (after the first) and `KEYD_REPLACE_PHONE` present it to vaultd again first; a vaultd that went into LOCKDOWN since the login answers `GB_ELOCKED`, and the session ends.
- Each wrapper keeps the scrypt cost it was made with; a login uses that cost, then makes the wrapper again at today's. A raised cost never turns a right PIN into a counted failure.
- Read errors are `GB_EBUSY` (never "no such driver"); a full medium is `GB_EFULL`; other write or sync errors are `GB_EBUSY`. `KEYD_REMOVE_DRIVER` that cannot read the slot fails and changes nothing. A slot holding an empty version (an erase cut short) is erased again, so both copies end zero.
- A memory or library failure inside OpenSSL is `GB_EBUSY` and costs no attempt; only a wrapper that does not open counts as a wrong guess.
- A removal retried after it went through (its reply lost) answers `GB_OK` with no new certificate.
- A damaged keystore (both copies of the header bad, a zero header beside drivers, an owner record that names no driver) makes keyd refuse everything.
- The keystore is opened only if it is a block device or a regular file with one link, owned by keyd's user with no group or other access, and not reached through a symlink. Interrupted reads and writes are resumed; a slot that would load as corrupt is never written.
- PINs are 6 to 15 decimal digits (SR-14); shorter or non-digit PINs are refused at validation, before keyd sees them. A `HANDOVER` retry still sends a well-formed PIN and share, but keyd does not check them (the owner slot may already be erased).
- The epoch is bound into every wrapper and erase certificate. A blank keystore starts at epoch 1; the boot-time erase step must write a fresh header with the old epoch + 1 instead of leaving it blank.
- An enrolment that cannot be undone completely (vaultd fails to destroy the new vault) leaves a vault whose keystore slot is empty, so no key opens it; the next enrolment into that slot destroys it and starts fresh. The erase on handover only moves keyd to ERASE_PENDING once that state is on disk, so a failed write can be retried at once.
- `keyd_handle` checks the message shape again, so a direct call with a bad field is refused (and wiped) before keyd uses it.
- `keyd_t` is not thread-safe: the resource manager holds one mutex around every call. A login runs scrypt with up to 256 MiB (`GBC_KDF_MAX_MEM`, the same bound OpenSSL is given), so only one runs at a time.

## QNX side (`keyd_main.c`)

`keyd -k <keystore partition> -i <identity file> -s <state dir>`

- One channel, `keyd_ch_t` at `/dev/keyd`, one server thread, one mutex around the core. keyd's calls to vaultd's admin channel run under it; vaultd never calls keyd, so nothing waits in a circle.
- keyd refuses to start when its keystore's epoch is not the identity file's (the boot-time erase did not finish), so a certificate never carries the wrong epoch. `keyd_init` checks this before it writes anything (a blank keystore with an identity epoch above 1 counts too) and fails with `GB_EVERSION`; the message says so. The early exits (identity file, boot counter, keystore open) lock every vault first.
- Refusals at step 3 or later are reported as `EV_SECPOL_DENY` with the caller, the devctl and the path. Reports go through the shared queue and sender (see vaultd's README): never sent under keyd's lock, never dropped without a count.
- keyd has no timer: lockouts are compared on each command, and a vault lock owed from the start is retried on each command.
- Calls to vaultd wait at most 2 P; one that times out is `GB_EBUSY` and its connection is dropped. Requests and replies are wiped from the resource manager's buffers (see vaultd's README).
- SIGTERM, SIGINT or SIGHUP, or a refused start: every secret in memory is wiped, the report queue gets 2 P to empty and what is left is counted on stderr, then keyd exits.
- **Test builds only** (`keyd.mk DEBUG_EXPORT=1`, scenario S2): `-X <file>` writes the device secret and every phone and recovery wrapper to `<file>` as a gbcarve list, after the start and after every command. The list only grows, so it still holds what a handover wiped. A release keyd has no `-X` and no export code: `strings keyd | grep -c KEYD-DEBUG-EXPORT` is 0. `tests/scenarios/s2_snapshot.sh` copies the raw disks before and after (UT-SR33-03).

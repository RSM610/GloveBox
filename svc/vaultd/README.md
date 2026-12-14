# vaultd (M5)

Per-driver vaults: create, unlock, lock, destroy, LOCKDOWN, the sentryd heartbeat watchdog, and the record commands apps use. Paths `/dev/vault/admin` and `/dev/vault/<class>`. Interface: tab 3 v1 (B0-BB).

| File | What |
| --- | --- |
| `vaultd.h`, `vaultd_core.c` | Command logic (validation step 6): vault state, LOCKDOWN, permissions, record encryption, erase certificates |
| `vault_store.h`, `vault_store.c` | On-disk layout: one directory per driver, one per class, atomic writes, the LOCKDOWN state file |
| `vaultd_main.c` | The QNX side (QNX only): encryption domains through libfscrypto, the resource manager for `/dev/vault/admin` and `/dev/vault/<class>`, the permission check, certificates from auditd, the reports, the watchdog tick |
| `vaultd.mk` | QNX build: `make -f svc/vaultd/vaultd.mk [ARCH=x86_64\|aarch64le]` |

Encryption path (S1, decided Dec 7; tab 4 has the reasons): two layers.

- Each driver's vault is its own Power-Safe encryption domain (number = driver id, 1 to 100), type AES-256-XTS, the standard mode for data at rest (IEEE 1619, NIST SP 800-38E). Lock is a hard lock with ENFORCE; destroy removes the domain, which destroys its key (crypto-erase), before the SR-33 partition overwrite.
- Inside the domain each record stays sealed with AES-256-GCM, bound to its driver, class and file name, and record file names stay a keyed hash. XTS has no integrity check; GCM makes a changed record an error, never data, and keeps records sealed from any other process while the domain is unlocked. This is what `vaultd_core.c` does today.
- keyd's vault key stays 32 bytes. vaultd splits it with HKDF-SHA256 (OpenSSL 3) into the domain's master key (as long as `fs_crypto_domain_key_size()` says) and a separate 32-byte record key, so no key does two jobs. The salt is the device id from the identity file.
- No silent downgrade: if the vault partition has no encryption, vaultd stays in LOCKDOWN and reports it. Domain 0 (unencrypted) is never used.

Rules the code keeps:

- Every start is LOCKDOWN with every vault locked, written to the state file. A domain that does not lock at a start is owed and reported only if it holds a vault (or the store cannot be read). The file is written on the way into LOCKDOWN only, not on every BLIND or GAP heartbeat; a failed write (at a start too) is retried by the tick, and does not stop the start. LOCKDOWN is also entered on `VAULT_LOCKDOWN`, a BLIND or GAP heartbeat, or a heartbeat older than 3 periods (checked on every tick and every data request; a clock that runs backwards counts as stale).
- LOCKDOWN ends only with `VAULT_UNLOCK` carrying `GB_F_REAUTH`, after a fresh HEALTHY heartbeat that arrived after the LOCKDOWN began.
- Outside LOCKDOWN an unlock still runs the watchdog first: a stale heartbeat means LOCKDOWN. A fresh SUSPECT heartbeat does not block logins (refusing them would let anyone who can make the monitor look SUSPECT lock drivers out).
- One vault is open at a time; keyd locks the old one first. A lock that does not take answers `GB_EBUSY` (the tick keeps trying), and while any lock is owed no other vault is unlocked.
- Create removes a domain left by a create cut short only after the disk shows no vault for that driver, adds the domain, gives the new `<ddd>` to it before its class directories, and hard-locks it. A create that fails removes the domain again, or locks it if it will not go. A wrong key for the open vault locks it; a memory or library failure inside OpenSSL (`GB_EBUSY`) is not a wrong key and leaves it open.
- Data commands work only on the open vault. Each checks `<class>_read` or `<class>_write` (tokens: `tokens_own`, and each app type sees only its own tokens) with the permission callback, which is `secpol_check_permission()` on QNX. A caller with no type, or a type containing `/`, is refused. Every denial is reported as `EV_VAULT_ACCESS_DENIED`.
- A record or check file that does not decrypt is an error, never data.
- Destroy first renames `<ddd>` to `<ddd>.dead` (atomic), empties it, then asks auditd to sign the erase certificate; the marker goes once it is signed. After a crash, the next start empties any marker at once and `vaultd_tick` gets the owed certificate. If auditd is down the vault is still gone and a retry asks only for the certificate. `DESTROY_ALL` reports the totals of the whole run across keyd's retries and vaultd restarts: a `run` file holds them, with one bit per vault the run has counted, from the run's first step until the reply that reports them, and while it exists `vaultd_tick` leaves owed certificates to keyd's retry. Each vault is counted in the run file before its `<ddd>.dead` marker goes, so a restart (or a failed save) in between clears the marker without signing or counting that vault again; a crash between the certificate and the save can only add a second certificate for the same erase. A `run` file vaultd did not write (count not matching its bits, an id out of range) stops the start. `DESTROY_ALL` with no vault left answers `GB_OK` with count 0. `DESTROY_ALL` closes the open vault before it erases anything, so a run that stops part way leaves none open.
- At most 512 records per class per driver, so `VAULT_LIST` stays bounded, and at most 64 tokens per app type, so no app can fill the class for the others. Counting an app's tokens skips any record it cannot open, so one damaged token record does not block every new token PUT in the class. `VAULT_LIST` does not skip such a record: one record that does not decrypt (damaged or tampered with) makes listing its class fail until it is removed, rather than return a list with an entry silently missing.
- Symlinks, or files where vaultd keeps a directory, are refused (a symlinked `<ddd>` stops the start); a record file that is a symlink is an error, never data; destroy never deletes outside the vault, and reads a directory again until nothing is left in it.
- The vault root must be vaultd's own directory with no group or other access.
- Every file is written to a fresh temporary file (a leftover at that name is removed, never written through), fsynced, renamed, and the directory fsynced.
- `vaultd_handle` checks the message shape again (driver and class ranges, lengths), so a direct call never indexes by an unchecked field.
- `vaultd_t` is not thread-safe: the resource manager holds one mutex around every call.
- Vault keys are 32 bytes (S1); keyd's `vkey_len` is 32.

## QNX side (`vaultd_main.c`)

`vaultd -r <vault dir> -m <vault mountpoint> -s <state dir> -i <identity file>`

- Domain calls: `fs_crypto_check` (anything but SUPPORTED stops the start), `fs_crypto_domain_add` (XTS, unlocked), `fs_crypto_file_set_domain` on the new empty `<ddd>` directory, `fs_crypto_domain_unlock` (`BAD_KEY` is a wrong key), `fs_crypto_domain_hard_lock` with `ENFORCE` (already locked or no such domain counts as locked), `fs_crypto_domain_remove`. Each is judged by its return value and its reply code together; anything unexpected is `GB_EBUSY`, never success.
- Two channels: `vault_admin_ch_t` for `/dev/vault/admin` and `vault_data_ch_t` for the five class paths, one server thread each, one mutex around the core. A caller whose type Glovebox does not name is an app (`GB_ROLE_APP`) on a data path and has no role on the admin path.
- Permissions: the nine `vault` class permissions (`<class>_read`, `<class>_write`, `tokens_own`) are looked up once at start, strict; a policy without them stops vaultd. Each data request is checked with `secpol_check_permission()` against vaultd's own type.
- Reports: every report names the caller of the devctl being served (pid, type, name), the devctl and the path (`aux[0]`, `aux[1]`), and the driver (`aux[2]`), which sentryd's R04 and R05 read. Refusals at step 3 or later are `EV_VAULT_ACCESS_DENIED`. Reports are queued under their own lock and sent by one thread without vaultd's lock, because sentryd calls vaultd while it holds its own: to sentryd, else auditd; one neither can be reached for waits, in order, and is tried each period; one a full queue (256) cannot hold, or both refuse, is counted, and the count rides on every later report.
- A tick thread calls `vaultd_tick()` every period P (watchdog, owed locks, state writes, certificates).
- A call to auditd (certificate signing) waits at most 2 P, so a hung auditd cannot hold vaultd's lock, and with it the watchdog, for good; a certificate not signed in time is owed and retried.
- The request is wiped from the resource manager's receive buffer once it is read, and the reply is sent by vaultd's own code and wiped at once (a record, a recovery code never stays in a buffer).
- `VAULT_LIST` decrypts up to 512 records under vaultd's lock; that bounds how long a data request can delay a heartbeat.
- SIGTERM, SIGINT or SIGHUP: the open domain is hard-locked, every owed lock tried once more, the key wiped; the report queue gets 2 P to empty, and what is left is counted on stderr; then vaultd exits. A refused start does the same.
- Failures that trying again will not fix (a read-only filesystem, an unknown domain type) are `GB_ECRYPTO`; a remove refused for lack of the mountpoint's group is `GB_EPERM`. `set_domain`'s ALREADY means the directory is in the given domain already, so it counts as done.
- Found on QNX 8.0 (spike S1, then the test runs of Dec 8 to 10):
  - `fs_crypto_domain_key_size()` returns the size in **bits**, not bytes, so vaultd divides by 8 before deriving the master key (256 bits for XTS: a 32-byte key).
  - Hard-locking a domain that is already locked fails with `EINVAL`. vaultd then queries the domain and counts `LOCKED` as done; anything else stays a failure.
  - The hard-lock flag is `FS_CRYPTO_HARD_LOCK_ACTION_ENFORCE`. After it, even root gets "Permission denied" on the vault's files until the domain is unlocked with its key.
  - A hard lock of a domain that does not exist answers `NOENTRY` (13). A hard-locked domain unlocks again with its key, and a locked domain can be removed (S1-7, S1-11).
- vaultd runs as `gb-vaultd` (111) and `gb-mount.sh` gives it the mountpoint's group each boot, so its domain calls work without root (image/README.md).
- Relied on but not independently verified: the receive buffer's size field; that `devctl()` makes `MsgSendv()` its first kernel call, so the timeout applies; that every domain comes back locked after a reboot (vaultd hard-locks every domain at start either way, so this is belt-and-braces).

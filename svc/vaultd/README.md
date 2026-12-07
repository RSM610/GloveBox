# vaultd (M5)

Per-driver vaults: create, unlock, lock, destroy, LOCKDOWN, the sentryd heartbeat watchdog, and the record commands apps use. Paths `/dev/vault/admin` and `/dev/vault/<class>`. Interface: tab 3 v1 (B0-BB).

| File | What |
| --- | --- |
| `vaultd.h`, `vaultd_core.c` | Command logic (validation step 6): vault state, LOCKDOWN, permissions, record encryption, erase certificates |
| `vault_store.h`, `vault_store.c` | On-disk layout: one directory per driver, one per class, atomic writes, the LOCKDOWN state file |

Encryption path (S1, decided Dec 7; tab 4 has the reasons): two layers.

- Each driver's vault is its own Power-Safe encryption domain (number = driver id, 1 to 100), type AES-256-XTS, the standard mode for data at rest (IEEE 1619, NIST SP 800-38E). Lock is a hard lock with ENFORCE; destroy removes the domain, which destroys its key (crypto-erase), before the SR-33 partition overwrite. This comes with vaultd's QNX side.
- Inside the domain each record stays sealed with AES-256-GCM, bound to its driver, class and file name, and record file names stay a keyed hash. XTS has no integrity check; GCM makes a changed record an error, never data, and keeps records sealed from any other process while the domain is unlocked. This is what `vaultd_core.c` does today.
- keyd's vault key stays 32 bytes. vaultd splits it with HKDF-SHA256 (OpenSSL 3) into the domain's master key (as long as `fs_crypto_domain_key_size()` says) and a separate 32-byte record key, so no key does two jobs. Today's core seals with the vault key itself; the split comes with the QNX side.
- No silent downgrade: if the vault partition has no encryption, vaultd stays in LOCKDOWN and reports it. Domain 0 (unencrypted) is never used.

Rules the code keeps:

- Every start is LOCKDOWN with every vault locked, written to the state file. The file is written on the way into LOCKDOWN only, not on every BLIND or GAP heartbeat; a failed write (at a start too) is retried by the tick, and does not stop the start. LOCKDOWN is also entered on `VAULT_LOCKDOWN`, a BLIND or GAP heartbeat, or a heartbeat older than 3 periods (checked on every tick and every data request; a clock that runs backwards counts as stale).
- LOCKDOWN ends only with `VAULT_UNLOCK` carrying `GB_F_REAUTH`, after a fresh HEALTHY heartbeat that arrived after the LOCKDOWN began.
- Outside LOCKDOWN an unlock still runs the watchdog first: a stale heartbeat means LOCKDOWN. A fresh SUSPECT heartbeat does not block logins (refusing them would let anyone who can make the monitor look SUSPECT lock drivers out).
- One vault is open at a time; keyd locks the old one first. A wrong key for the open vault locks it; a memory or library failure inside OpenSSL (`GB_EBUSY`) is not a wrong key and leaves it open.
- Data commands work only on the open vault. Each checks `<class>_read` or `<class>_write` (tokens: `tokens_own`, and each app type sees only its own tokens) with the permission callback, which is `secpol_check_permission()` on QNX. A caller with no type, or a type containing `/`, is refused. Every denial is reported as `EV_VAULT_ACCESS_DENIED`.
- A record or check file that does not decrypt is an error, never data.
- Destroy first renames `<ddd>` to `<ddd>.dead` (atomic), empties it, then asks auditd to sign the erase certificate; the marker goes once it is signed. After a crash, the next start empties any marker at once and `vaultd_tick` gets the owed certificate. If auditd is down the vault is still gone and a retry asks only for the certificate. `DESTROY_ALL` reports the totals of the whole run across keyd's retries and vaultd restarts: a `run` file holds them, with one bit per vault the run has counted, from the run's first step until the reply that reports them, and while it exists `vaultd_tick` leaves owed certificates to keyd's retry. Each vault is counted in the run file before its `<ddd>.dead` marker goes, so a restart (or a failed save) in between clears the marker without signing or counting that vault again; a crash between the certificate and the save can only add a second certificate for the same erase. A `run` file vaultd did not write (count not matching its bits, an id out of range) stops the start. `DESTROY_ALL` with no vault left answers `GB_OK` with count 0. `DESTROY_ALL` closes the open vault before it erases anything, so a run that stops part way leaves none open.
- At most 512 records per class per driver, so `VAULT_LIST` stays bounded, and at most 64 tokens per app type, so no app can fill the class for the others.
- Symlinks, or files where vaultd keeps a directory, are refused (a symlinked `<ddd>` stops the start); a record file that is a symlink is an error, never data; destroy never deletes outside the vault, and reads a directory again until nothing is left in it.
- The vault root must be vaultd's own directory with no group or other access.
- Every file is written to a fresh temporary file (a leftover at that name is removed, never written through), fsynced, renamed, and the directory fsynced.
- `vaultd_handle` checks the message shape again (driver and class ranges, lengths), so a direct call never indexes by an unchecked field.
- `vaultd_t` is not thread-safe: the resource manager holds one mutex around every call.
- Vault keys are 32 bytes (S1); keyd's `vkey_len` is 32.

There is no QNX resource manager (`vaultd_main.c`) yet, so vaultd does not run on the target on its own. The core's event reports return nothing, so the QNX side must not lose one: a report sentryd cannot take goes to auditd (`AUDIT_SELF`), and one neither can take waits in a queue and is retried, with a count of any that a full queue drops.

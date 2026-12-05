# keyd (M4, track 2)

Driver login, enrolment, phone and recovery wrappers (SR-30), handover (SR-33). Path `/dev/keyd`, type `keyd_t`. Interface: tab 3 v1.

| File | What |
| --- | --- |
| `keystore.h`, `keystore.c` | Raw-partition keystore: 512-byte slots, each with version, slot number, generation and SHA-256 check, kept twice (202 slots, 103,424 bytes). Slot 0 is the header (device secret, handover state, owner); slots 1 to 100 are drivers. |
| `keyd.h`, `keyd_core.c` | Command logic (validation step 6). vaultd and the event reporter are passed in as function tables, so the logic runs and is tested on the host. |

Rules the code keeps:

- A login attempt is counted on disk before it is tested; if that write fails, nothing is tested.
- Every 5th failure locks the driver out: 30 s, doubling, 24 h cap. One counter per driver for the phone wrapper, the recovery code and owner commands. A restart never shortens a lockout.
- A switch locks the old vault before the new one is unlocked; if the lock fails, the unlock is never sent.
- The phone wrapper can be replaced once per recovery-code login.
- Handover: from the HANDOVER_STARTED marker on, every command is refused except HANDOVER, which only finishes the erase (a restart also finishes it). After it, everything is refused until the boot-time erase step.
- Every slot is stored twice. A store writes the copy that does not hold the newest version first, then the other, so a write cut off by power loss leaves the old or the new version whole and keyd keeps working; a finished store leaves both copies equal, so no older wrapper stays on the medium. Load takes the newest valid copy. Erasing zeroes both.
- A damaged keystore (both copies of the header bad, a zero header beside drivers, an owner record that names no driver) makes keyd refuse everything.
- The keystore is opened only if it is a block device or a regular file with one link, owned by keyd's user with no group or other access, and not reached through a symlink. Interrupted reads and writes are resumed; a slot that would load as corrupt is never written.
- PINs are 6 to 15 decimal digits (SR-14); shorter or non-digit PINs are refused at validation, before keyd sees them. A `HANDOVER` retry still sends a well-formed PIN and share, but keyd does not check them (the owner slot may already be erased).
- The epoch is bound into every wrapper and erase certificate. A blank keystore starts at epoch 1; the boot-time erase step must write a fresh header with the old epoch + 1 instead of leaving it blank.
- An enrolment that cannot be undone completely (vaultd fails to destroy the new vault) leaves a vault whose keystore slot is empty, so no key opens it; the next enrolment into that slot destroys it and starts fresh. The erase on handover only moves keyd to ERASE_PENDING once that state is on disk, so a failed write can be retried at once.
- `keyd_handle` checks the message shape again, so a direct call with a bad field is refused (and wiped) before keyd uses it.
- `keyd_t` is not thread-safe: the resource manager holds one mutex around every call. A login runs scrypt with up to 256 MiB (`GBC_KDF_MAX_MEM`, the same bound OpenSSL is given), so only one runs at a time.

There is no QNX resource manager or vaultd client yet, so keyd does not run on the target on its own.

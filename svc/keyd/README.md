# keyd (M4, track 2)

Driver login, enrolment, phone and recovery wrappers (SR-30), handover (SR-33). Path `/dev/keyd`, type `keyd_t`. Interface: tab 3 v1.

| File | What |
| --- | --- |
| `keystore.h`, `keystore.c` | Raw-partition keystore: 512-byte slots, each with version, slot number and SHA-256 check. Slot 0 is the header (device secret, handover state, owner); slots 1 to 100 are drivers. |
| `keyd.h`, `keyd_core.c` | Command logic (validation step 6). vaultd and the event reporter are passed in as function tables, so the logic runs and is tested on the host. |

Rules the code keeps:

- A login attempt is counted on disk before it is tested; if that write fails, nothing is tested.
- Every 5th failure locks the driver out: 30 s, doubling, 24 h cap. One counter per driver for the phone wrapper, the recovery code and owner commands. A restart never shortens a lockout.
- A switch locks the old vault before the new one is unlocked; if the lock fails, the unlock is never sent.
- The phone wrapper can be replaced once per recovery-code login.
- Handover: from the HANDOVER_STARTED marker on, every command is refused except HANDOVER, which only finishes the erase (a restart also finishes it). After it, everything is refused until the boot-time erase step.
- A damaged keystore (bad header, zero header beside drivers, owner record that names no driver) makes keyd refuse everything.

There is no QNX resource manager or vaultd client yet, so keyd does not run on the target on its own.

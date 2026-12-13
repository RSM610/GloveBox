# gbmaint (SR-33)

The boot-time erase step of the handover (tab 3 "Handover and erase sequence", step 5; tab 9 "How erasure works"). keyd ends a handover with the keystore header at `KS_ERASE_PENDING`; gbmaint runs once at the next boot, before the vault partition is mounted and before any Glovebox service starts, and finishes the erase at block level, where Power-Safe's copy-on-write cannot keep old blocks.

| File | What |
| --- | --- |
| `gbmaint.h`, `gbmaint_core.c` | The erase: when it runs, the steps, resuming, the overwrite itself |
| `gbmaint_main.c` | The command line and `mkqnx6fs` |

The steps, each recorded in the note file before the next begins:

1. note STARTED with the new epoch (old + 1); nothing is overwritten yet
2. overwrite the whole raw vault partition with zeros
3. overwrite the whole raw keystore partition with zeros
4. make a fresh, empty filesystem on the vault partition (`mkqnx6fs -q`; encryption is turned on when it is mounted with `crypto=enable`)
5. write a new keystore header: the new epoch, state NORMAL, no owner, a fresh device secret from the system RNG
6. write the identity file at the new epoch, then note DONE

Rules the code keeps:

- Nothing is overwritten unless the header says `KS_ERASE_PENDING` or an unfinished note says the erase began. A damaged, empty or normal header is never a reason to erase; a header that cannot be read is tried again at the next boot.
- The identity file is read before anything is overwritten: without it the erase stops while nothing is lost (the new identity file keeps the device id and takes the new epoch).
- The vault partition is never overwritten or rebuilt while something is mounted on the vault mountpoint.
- A power cut resumes from the note. Until the note is DONE, keyd finds no header, or an epoch that disagrees with the identity file, and refuses everything (fail closed).
- The note is replaced whole (write, fsync, rename, fsync the directory). Its format is one line: `GBMAINT1 <step> <epoch> <vault bytes> <keystore bytes>`.
- An epoch that cannot go up (`UINT32_MAX - 1` or more) stops the erase before anything is overwritten.
- The overwrite runs to the end of the partition: the size `lseek(SEEK_END)` gives, or, on a device that gives none, until a write returns `ENOSPC` or 0. Any other error, or a device shorter than its size, fails the step (`ebusy`) and the next boot tries again; an overwrite is never reported done early. The demo's handover erase runs this on the QNX target; the host tests cover a regular file, and no test has a device that gives no size.
- gbmaint never follows a symlink to a partition, and refuses anything that is not a regular file or a block device.

auditd logs `EV_ERASE_DONE` (source gbmaint, HIGH, the epoch and byte counts) from the DONE note at its next start, once per epoch (`auditd -e`). gbmaint has no channel and talks to no server.

Tested on the host (UT-SR33-01, `tests/unit/gbmaint`): nothing pending in each header state; a full erase and a second run that does nothing; mkfs failing and the next run resuming; a resume from every step; a mounted vault refused; a missing identity file; the epoch limit; the note and identity codecs; the overwrite on a file, a missing path, an empty file and a symlink.

## QNX side (`gbmaint_main.c`)

`gbmaint -k <keystore partition> -V <vault partition> -m <vault mountpoint> -i <identity file> -n <note file> [-M <mkqnx6fs>]`, built by `gbmaint.mk`.

- SLM runs it first, as the component `gb-gbmaint` (`image/snippets/slm.custom`): before the vault mount and before any Glovebox service. Exit 0: no erase pending, or the erase finished (one summary line on stdout). Exit 1: the erase stopped, with the last step done on stderr; the next boot resumes it. Exit 2: usage.
- `mkqnx6fs` is `/system/bin/mkqnx6fs` unless `-M` names another; it is started with `posix_spawn` and must exit 0.

# Codelab: build Glovebox and run the demo yourself

The same guide, step by step in the browser: <https://rsm610.github.io/GloveBox/glovebox/> (its source is `codelab/glovebox.md`, exported with Google's `claat` into `docs/glovebox/`).

This takes you from a fresh clone to the full demo on two QEMU guests:

- Part 1 needs nothing but Linux: build, test and check the saved evidence (about 6 minutes with the optional extras). The demo in Part 5 needs Part 1's host tools, so do Part 1 first.
- Parts 2 to 5 need QNX SDP 8.0: build the images and run the demo (about 15 minutes, once the SDP is installed).
- Part 6 (optional, about 3 minutes) builds the release image and checks what it leaves out.

Tested on Fedora 44 (x86_64) with QEMU 10.2 and KVM.

## Part 1: build and test on Linux

You need gcc or clang, make and the OpenSSL 3 development headers (`openssl-devel` on Fedora, `libssl-dev` on Debian or Ubuntu).

```sh
git clone https://github.com/RSM610/GloveBox.git
cd GloveBox
make -f host.mk test        # builds everything, runs every unit test; warnings are errors
make -f host.mk tools       # gbverify, gbcarve, gbconsole in build/host-cc-none/host/ (make test
                            # already built them; this only makes sure)
```

`make test` ends with one `PASS <suite>` line per test suite (`PASS keyd/test_keyd`, …). Optional extras:

```sh
make -f host.mk CC=clang SANITIZE=address,undefined test    # under ASan and UBSan
sh tests/trace.sh                                           # every required test ID has a passing test
make -f host.mk coverage                                    # line coverage, gate 80%
```

**Check the saved demo run.** `evidence/demo-run/` is a real run of the demo. Verify its audit log against the key fingerprint the car reported:

```sh
FP=fde0674a64ca33c1e122829b6e1e34eb09096b51d6a9f0cfaa84b8ef778067c7
build/host-cc-none/host/gbverify/gbverify -f $FP evidence/demo-run/audit.log
```

It prints `OK 19846 records, seq 1 to 19846, …`. Now change one byte of a copy and check again:

```sh
cp evidence/demo-run/audit.log changed.log
printf 'X' | dd of=changed.log bs=1 seek=40000 conv=notrunc 2> /dev/null
build/host-cc-none/host/gbverify/gbverify -f $FP changed.log    # FAULT … at record N, exit 1
rm changed.log
```

**See the log in the console.** gbconsole draws the vaults, the monitor, a timeline and the alerts from a verified log. Use a terminal of at least 120×35. Press `a` to switch the timeline between the records worth reading and every record, and `q` to quit.

```sh
build/host-cc-none/host/gbconsole/gbconsole -f $FP evidence/demo-run/audit.log
```

Without a large enough terminal, or in a script, `-1` prints one screen and exits (`-g 40x150` sets its size), with the same verdict and exit status as gbverify: `build/host-cc-none/host/gbconsole/gbconsole -f $FP -1 -g 40x150 evidence/demo-run/audit.log`.

## Part 2: what you need for the guests

- **QNX SDP 8.0**, installed with the QNX Software Center. A free non-commercial licence (QNX Everywhere) works. Install the Encrypted Filesystem package too (it provides libfscrypto).
- **QEMU with KVM** (`qemu-system-x86_64`, and access to `/dev/kvm`).
- About 2 GB of disk space for the two guests.
- **The host tools from Part 1** (`make -f host.mk tools`): the demo searches the disks with gbcarve and checks the log with gbverify on the host.

Work in a folder that holds the repository and the two guests side by side:

```text
<work>/
  GloveBox/     this repository
  vm-test/      the Glovebox test image (Part 3)
  vm-plain/     a plain QNX image, the "typical head unit" (Part 4)
```

Every command from here on assumes you have sourced the SDP's environment in that shell:

```sh
source <SDP>/qnxsdp-env.sh
```

Each guest folder needs two small scripts, which the demo calls. Save both in each guest folder and make them executable (`chmod +x start.sh ssh.sh`).

`start.sh` boots the folder's image with two extra disks and ssh on `127.0.0.1:2222`:

```sh
#!/bin/sh
# start.sh - boot this folder's QNX image in QEMU (KVM, 2 CPUs, 2 GB RAM).
# The disks after the system disk become /dev/hd1 and /dev/hd2 on the guest.
cd "$(dirname "$0")" || exit 1
DISK1=vault.img DISK2=keystore.img        # vm-plain: DISK1=enc.img DISK2=plain.img
rm -f output/qemu.out
qemu-system-x86_64 -smp 2 --enable-kvm --cpu host -m 2G \
  -drive file=output/disk-qemu.vmdk,if=ide,index=0,id=drv0 \
  -drive file=$DISK1,format=raw,if=ide,index=1,id=drv1 \
  -drive file=$DISK2,format=raw,if=ide,index=2,id=drv2 \
  -netdev user,id=net0,hostfwd=tcp:127.0.0.1:2222-:22 -device virtio-net-pci,netdev=net0 \
  -pidfile output/qemu.pid -display none -kernel output/ifs.bin -serial file:output/qemu.out \
  -object rng-random,filename=/dev/urandom,id=rng0 -device virtio-rng-pci,rng=rng0 \
  -monitor none -daemonize || exit 1
for i in $(seq 1 40); do ./ssh.sh true 2> /dev/null && { echo "VM up"; exit 0; }; sleep 2; done
echo "VM did not come up"; exit 1
```

`ssh.sh` runs a command on the guest as root:

```sh
#!/bin/sh
cd "$(dirname "$0")" || exit 1
exec ssh -i ./id_ed25519 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
  -o LogLevel=ERROR -o ConnectTimeout=5 -p 2222 root@127.0.0.1 "$@"
```

Both guests use port 2222, so **only one runs at a time**. Stop a guest with `kill $(cat <guest>/output/qemu.pid)`. The demo starts the guest it needs and stops the plain one when the baseline ends. It leaves the Glovebox guest running when it finishes, so you can look around on it (`vm-test/ssh.sh`); stop it before you start the other guest.

## Part 3: build the Glovebox test image

**1. Build the QNX binaries**, from the repository:

```sh
cd <work>/GloveBox
for s in auditd vaultd keyd canaryd sentryd gbmaint; do make -f svc/$s/$s.mk ARCH=x86_64; done
make -f apps/apps.mk ARCH=x86_64
make -f svc/keyd/keyd.mk ARCH=x86_64 DEBUG_EXPORT=1     # the test build of keyd (see below)
```

**2. Put the configuration into a new image folder.** `apply.sh` writes the SLM start-up, the service users and the boot-image contents into `local/snippets`:

```sh
mkdir -p ../vm-test/local
ssh-keygen -t ed25519 -N '' -f ../vm-test/id_ed25519
image/apply.sh ../vm-test test
cat policy/glovebox.secpol policy/glovebox-learned.secpol policy/glovebox-test-launch.secpol \
    > ../vm-test/glovebox-test.secpol
```

`apply.sh` ends by printing this step's build command too.

**3. Build the image** with mkqnximage (under a minute), and make its two Glovebox disks:

```sh
cd ../vm-test
mkqnximage --type=qemu --arch=x86_64 --slm=yes --pathtrust=yes --secure-data=nosuid \
    --secpol=secure --policy=$PWD/glovebox-test.secpol --ssh-ident=$PWD/id_ed25519.pub \
    --data-size=512 --ram=2G --clean --noprompt
truncate -s 256M vault.img       # /dev/hd1: the vaults
truncate -s 1M keystore.img      # /dev/hd2: the keystore, raw
```

Add `start.sh` and `ssh.sh` from Part 2. You don't need to provision the car: the demo does that itself.

**Why "test" image?** Two things in it exist only so a script can drive and check the story:

- The root shell may start programs under any Glovebox type (the services', the UI's and the apps'), and as the services' and the apps' users (`glovebox-test-launch.secpol`). The demo uses this to drive logins and attacks, to restart sentryd with a test option, and to run the spoofprobe attack client as keyd in S7.
- keyd writes its keys to a list (`DEBUG_EXPORT=1`), so gbcarve can show them on the keystore disk before a handover, and gone after it.

The release image has neither: Part 6 builds it.

## Part 4: build the plain head unit

This is ordinary QNX with no Glovebox: it shows what a typical head unit leaves behind.

```sh
mkdir -p <work>/vm-plain/local/snippets && cd <work>/vm-plain
echo '[uid=0 gid=0 perms=0755] bin/mkqnx6fs=sbin/mkqnx6fs' > local/snippets/system_files.custom
ssh-keygen -t ed25519 -N '' -f id_ed25519
mkqnximage --type=qemu --arch=x86_64 --ssh-ident=$PWD/id_ed25519.pub --data-size=512 --ram=2G \
    --clean --noprompt
truncate -s 256M enc.img         # /dev/hd1: not used by the demo
truncate -s 64M plain.img        # /dev/hd2: the head unit's data disk
```

Add `start.sh` (with `DISK1=enc.img DISK2=plain.img`) and `ssh.sh`.

## Part 5: run the demo

First make sure the host tools from Part 1 are built (`make -f host.mk tools` in `GloveBox/`; the demo stops with a message if they are missing). Then, from `<work>`, in a terminal of at least 100 columns:

```sh
GloveBox/demo/demo.sh vm-test vm-plain results          # pauses after each chapter
GloveBox/demo/demo.sh -y vm-test vm-plain results       # or straight through (about 6 minutes)
```

- **Without `-y` it pauses after each chapter:** press Enter to go on.
- **First, the baseline:** the plain head unit stores two drivers' data, is factory reset, and gbcarve still finds every record on its disk.
- **Then Glovebox:** the car is provisioned, and every chapter runs with its checks: two drivers, a lost phone and the parked car's disks, a malicious app, crashes, a trace grab, the monitor stopped and losing events, the canary killed, the handover, a compromised service trying to forge the audit log, and the audit log itself.

**Watch it live.** Once the car is up, the demo prints a command like `results/console.sh`. Run it in a second terminal (at least 120×35) to watch gbconsole follow the car. Start it from `<work>`, as the demo was: its paths are relative to that folder. It shows logins, alerts, lockdowns and the erase as they happen.

**When it ends**, it prints `ALL 89 CHECKS PASSED` (or what failed) and leaves the evidence in `results/`:

- `checks.txt` and `transcript.txt`: every check, and every command with its output
- `gbcarve-*.txt`: each disk search
- `audit.log`: the car's log
- `frames/`: gbconsole snapshots

`demo/README.md` explains each chapter and each file.

## Part 6 (optional): the release image

The image a car would ship: keyd without the debug export, no attack apps, neither qconn nor the crash dumper started, no test type in its policy, and `/data` mounted `noexec`. The scenarios are not run on it, because its root shell cannot act as the UI or an app. `release-check.sh` checks what it leaves out. It shares port 2222 with the other guests, so stop `vm-test` first.

**1. The folder, its key and the configuration.** The binaries are Part 3's: the first two lines of its step 1 build the release keyd (the `DEBUG_EXPORT=1` keyd goes to a separate folder, and `apply.sh release` refuses a keyd that has the export).

```sh
cd <work>/GloveBox
mkdir -p ../vm-release/local
ssh-keygen -t ed25519 -N '' -f ../vm-release/id_ed25519
image/apply.sh ../vm-release release
cat policy/glovebox.secpol policy/glovebox-learned.secpol > ../vm-release/glovebox-release.secpol
```

**2. Build the image.** The options are the test image's, except `--secure-data=noexec` and the policy, which leaves out the test-launch rules:

```sh
cd ../vm-release
mkqnximage --type=qemu --arch=x86_64 --slm=yes --pathtrust=yes --secure-data=noexec \
    --secpol=secure --policy=$PWD/glovebox-release.secpol --ssh-ident=$PWD/id_ed25519.pub \
    --data-size=512 --ram=2G --clean --noprompt
```

Add `start.sh` and `ssh.sh` from Part 2, with the same disks as `vm-test` (`DISK1=vault.img DISK2=keystore.img`). You don't need to make the disks: the check does.

**3. Check it**, from `<work>`:

```sh
GloveBox/demo/release-check.sh -y vm-release release-results
```

It blanks the guest's two disks, boots it, checks that only auditd runs before provisioning, provisions it and reboots. Then it checks what is missing and what root cannot do, verifies the audit log, and stops the guest. It ends with `ALL 25 CHECKS PASSED`, and `release-results/` holds the transcript and the log.

## If something goes wrong

| Symptom | Cause and fix |
|---|---|
| `start.sh`: "Could not open … resource temporarily unavailable" | That guest is already running (QEMU holds a lock on its disks). Stop it first: `kill $(cat <guest>/output/qemu.pid)`. |
| The demo says another guest answers on port 2222 | The other guest is running. Stop it; the demo starts the one it needs. |
| The demo stops at once: "… is missing: build the host tools first" | Build them: `make -f host.mk tools` in `GloveBox/` (Part 1). |
| `apply.sh`: "… not built" | Run step 1 of Part 3 again: every service and app, plus the `DEBUG_EXPORT=1` keyd. |
| `apply.sh`: "… has no local/ folder" | Make it first: `mkdir -p <folder>/local` (Part 3 step 2, Part 6 step 1). |
| Only auditd runs on the guest | The car is not provisioned (fail closed). The demo provisions it; by hand, run `gb-provision.sh --yes` and reboot. |
| gbconsole looks broken | Make the terminal at least 120×35. |
| The guest starts but `start.sh` says "VM did not come up"; `<guest>/output/qemu.out` shows "Can't mount /boot, /system, /data" | QEMU adds a `parentCID=` line to `<guest>/output/disk-qemu.vmdk` on each start. After many starts the 512-byte descriptor cuts off its last line, `RW <sectors> FLAT "disk-qemu" 0`. Stop the guest, keep a copy of the file, and put back one `parentCID=ffffffff` line and that last line (`<sectors>` is the size of `output/disk-qemu` divided by 512). Rebuilding the image with `--clean` also resets it. |

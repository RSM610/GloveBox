authors: Syed Areeb Zaheer, Rida Shahid Malik
summary: Build Glovebox on QNX 8.0, run the demo on QEMU, and check the evidence yourself
id: glovebox
categories: qnx,automotive,security
environments: Web
status: Published
feedback link: https://github.com/RSM610/GloveBox/issues

# Glovebox: build it and run the demo on QNX 8.0

## Overview
Duration: 0:03:00

Glovebox is a privacy layer for a QNX 8.0 head unit. It does four things:

* It gives each driver an encrypted vault, opened by a PIN, the car's key fob and a share from their phone.
* It refuses and kills apps that pry, using QNX security policy and a monitor that watches the kernel's security events.
* It locks every vault when something looks wrong.
* When the car is sold, it erases everything and issues signed proof.

### What you'll do

* Build Glovebox and run every unit test on Linux, with no QNX needed.
* Verify the audit log from a saved demo run, and catch a one-byte change.
* Build two QEMU guests with QNX SDP 8.0: the Glovebox test image and a plain head unit.
* Run the full demo: **89 scripted checks**.
* Optionally, build the release image and check it: **25 checks**.

### What you'll need

* Linux x86_64 with gcc or clang, make and the OpenSSL 3 headers. That's all for steps 2 and 3.
* For the guests (step 4 on): **QNX SDP 8.0** (the free QNX Everywhere licence works), QEMU with KVM, and about 2 GB of disk space.

### How long it takes

* Steps 2 and 3: about 6 minutes.
* Steps 4 to 8: about 15 minutes once the SDP is installed.
* Step 9: about 3 minutes.

Tested on Fedora 44 (x86_64) with QEMU 10.2 and KVM.

The source is on GitHub: [RSM610/GloveBox](https://github.com/RSM610/GloveBox). The same guide is also in the repo as [CODELAB.md](https://github.com/RSM610/GloveBox/blob/main/CODELAB.md).

## Build and test on Linux
Duration: 0:04:00

You need gcc or clang, make and the OpenSSL 3 development headers: `openssl-devel` on Fedora, `libssl-dev` on Debian or Ubuntu.

```sh
git clone https://github.com/RSM610/GloveBox.git
cd GloveBox
make -f host.mk test        # builds everything, runs every unit test; warnings are errors
make -f host.mk tools       # gbverify, gbcarve, gbconsole in build/host-cc-none/host/
```

`make test` ends with one `PASS &lt;suite&gt;` line per test suite, for example `PASS keyd/test_keyd`.

### Optional extras

```sh
make -f host.mk CC=clang SANITIZE=address,undefined test    # under ASan and UBSan
sh tests/trace.sh                                           # every required test ID has a passing test
make -f host.mk coverage                                    # line coverage, gate 80%
```

<aside class="positive">
The same unit suites also run on the QNX target under the real security policy. The last run, 363 tests and 0 failures, is in <code>evidence/qnx-unit-tests.txt</code>.
</aside>

## Check the saved demo run
Duration: 0:03:00

`evidence/demo-run/` is a real run of the demo. The car signs every audit record. Verify its log against the key fingerprint the car reported:

```sh
FP=fde0674a64ca33c1e122829b6e1e34eb09096b51d6a9f0cfaa84b8ef778067c7
build/host-cc-none/host/gbverify/gbverify -f $FP evidence/demo-run/audit.log
```

It prints `OK 19846 records, seq 1 to 19846, …`.

### Change one byte, and check again

```sh
cp evidence/demo-run/audit.log changed.log
printf 'X' | dd of=changed.log bs=1 seek=40000 conv=notrunc 2> /dev/null
build/host-cc-none/host/gbverify/gbverify -f $FP changed.log    # FAULT … at record N, exit 1
rm changed.log
```

gbverify names the first record that no longer verifies.

### See the log in the console

gbconsole draws the vaults, the monitor, a timeline and the alerts from a verified log. Use a terminal of at least 120×35.

```sh
build/host-cc-none/host/gbconsole/gbconsole -f $FP evidence/demo-run/audit.log
```

Press `a` to switch the timeline between the records worth reading and every record, and `q` to quit.

<aside class="positive">
Without a large enough terminal, or in a script, <code>-1</code> prints one screen and exits (<code>-g 40x150</code> sets its size). It gives the same verdict and exit status as gbverify: <code>build/host-cc-none/host/gbconsole/gbconsole -f $FP -1 -g 40x150 evidence/demo-run/audit.log</code>
</aside>

## What you need for the guests
Duration: 0:05:00

From here on you need:

* **QNX SDP 8.0**, installed with the QNX Software Center. A free non-commercial licence (QNX Everywhere) works. Install the **Encrypted Filesystem** package too: it provides libfscrypto.
* **QEMU with KVM**: `qemu-system-x86_64`, and access to `/dev/kvm`.
* About 2 GB of disk space for the two guests.
* **The host tools from step 2** (`make -f host.mk tools`). The demo searches the disks with gbcarve and checks the log with gbverify on the host.

### Folder layout

Work in a folder that holds the repository and the two guests side by side:

```text
<work>/
  GloveBox/     this repository
  vm-test/      the Glovebox test image (next step)
  vm-plain/     a plain QNX image, the "typical head unit"
```

Every command from here on assumes you have sourced the SDP's environment in that shell:

```sh
source <SDP>/qnxsdp-env.sh
```

### Two scripts in each guest folder

The demo calls these. Save both in each guest folder and make them executable (`chmod +x start.sh ssh.sh`).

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

<aside class="negative">
Both guests use port 2222, so <strong>only one runs at a time</strong>. Stop a guest with <code>kill $(cat &amp;lt;guest&amp;gt;/output/qemu.pid)</code>. The demo starts the guest it needs and stops the plain one when the baseline ends. It leaves the Glovebox guest running when it finishes, so stop that before you start another guest.
</aside>

## Build the Glovebox test image
Duration: 0:05:00

### 1. Build the QNX binaries

From the repository:

```sh
cd <work>/GloveBox
for s in auditd vaultd keyd canaryd sentryd gbmaint; do make -f svc/$s/$s.mk ARCH=x86_64; done
make -f apps/apps.mk ARCH=x86_64
make -f svc/keyd/keyd.mk ARCH=x86_64 DEBUG_EXPORT=1     # the test build of keyd (see below)
```

qcc builds each one with warnings as errors, `_FORTIFY_SOURCE=2`, the stack protector, PIE and full RELRO.

### 2. Put the configuration into a new image folder

`apply.sh` writes the SLM start-up, the service users and the boot-image contents into `local/snippets`:

```sh
mkdir -p ../vm-test/local
ssh-keygen -t ed25519 -N '' -f ../vm-test/id_ed25519
image/apply.sh ../vm-test test
cat policy/glovebox.secpol policy/glovebox-learned.secpol policy/glovebox-test-launch.secpol \
    > ../vm-test/glovebox-test.secpol
```

`apply.sh` ends by printing the next step's build command too.

### 3. Build the image and its two Glovebox disks

mkqnximage takes under a minute:

```sh
cd ../vm-test
mkqnximage --type=qemu --arch=x86_64 --slm=yes --pathtrust=yes --secure-data=nosuid \
    --secpol=secure --policy=$PWD/glovebox-test.secpol --ssh-ident=$PWD/id_ed25519.pub \
    --data-size=512 --ram=2G --clean --noprompt
truncate -s 256M vault.img       # /dev/hd1: the vaults
truncate -s 1M keystore.img      # /dev/hd2: the keystore, raw
```

Add `start.sh` and `ssh.sh` from the previous step. You don't need to provision the car: the demo does that itself.

### Why a "test" image?

Two things in it exist only so a script can drive and check the story:

* The root shell may start programs under any Glovebox type (the services', the UI's and the apps'), and as the services' and the apps' users (`glovebox-test-launch.secpol`). The demo uses this to drive logins and attacks, to restart sentryd with a test option, and to run the spoofprobe attack client as keyd.
* keyd writes its keys to a list (`DEBUG_EXPORT=1`), so gbcarve can show them on the keystore disk before a handover, and gone after it.

The release image has neither; step 9 builds it.

## Build the plain head unit
Duration: 0:03:00

This is ordinary QNX with no Glovebox. It shows what a typical head unit leaves behind after a factory reset.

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

## Run the demo
Duration: 0:08:00

First make sure the host tools from step 2 are built (`make -f host.mk tools` in `GloveBox/`). The demo stops with a message if they are missing. Then, from `&lt;work&gt;`, in a terminal of at least 100 columns:

```sh
GloveBox/demo/demo.sh vm-test vm-plain results          # pauses after each chapter
GloveBox/demo/demo.sh -y vm-test vm-plain results       # or straight through (about 6 minutes)
```

Without `-y` the demo pauses after each chapter: press Enter to go on.

### What happens

1. **The baseline.** The plain head unit stores two drivers' data and is factory reset. gbcarve still finds every record on its disk.
2. **A new car.** Glovebox is provisioned, and the services come up under their own security types.
3. **S1, two drivers.** Each driver sees only their own data, and a wrong PIN is refused.
4. **S2, a lost phone and a parked car.** A recovery code replaces the phone, and the old phone is refused. With the car off, both encryption domains are locked, and the parked car's disks hold no driver data.
5. **S3, a malicious app.** The policy refuses every step, and sentryd kills the app.
6. **S4, crashes.** No driver data and none of keyd's secrets reach the disk.
7. **S5, a trace grab.** It is refused, and every vault locks.
8. **S6 and the canary.** With the monitor stopped, blinded or its canary killed, the car fails closed, and SLM restarts what stopped.
9. **The handover.** Erase certificates are issued and the disks are erased at boot. After that, no driver data and no old keys are on any disk.
10. **S7 and S8.** A compromised service cannot forge the audit log, and a one-byte change is caught.

### When it ends

It prints `ALL 89 CHECKS PASSED` (or what failed) and leaves the evidence in `results/`:

* `checks.txt` and `transcript.txt`: every check, and every command with its output
* `gbcarve-*.txt`: each disk search
* `audit.log`: the car's signed log
* `frames/`: gbconsole snapshots

`demo/README.md` in the repo explains each chapter and each file.

## Watch it live in gbconsole
Duration: 0:02:00

Once the car is up, the demo prints a command like `results/console.sh`. Run it in a second terminal of at least 120×35, started from `&lt;work&gt;` as the demo was, because its paths are relative to that folder.

```sh
results/console.sh
```

gbconsole follows the car's audit log as it is written and verifies each record. It shows:

* each driver's vault, open or locked;
* the monitor's state and its event rate;
* a timeline of logins, refusals, lockdowns and the erase;
* the alerts, such as a kill, a lockdown or the canary going silent.

Press `q` to quit.

<aside class="positive">
You will also see <code>FLOOD ... rule=R11</code> alerts naming the disk driver (<code>devb_t__run</code>) during the disk copies and the erase. The monitor flags any type that sends more than 200 events a second, but it acts only on apps, so the system's own drivers keep running.
</aside>

## Optional: build and check the release image
Duration: 0:05:00

This is the image a car would ship:

* keyd without the debug export;
* no attack apps;
* neither qconn nor the crash dumper started;
* no test type in its policy;
* `/data` mounted `noexec`.

The scenarios are not run on it, because its root shell cannot act as the UI or an app. `release-check.sh` checks what it leaves out.

<aside class="negative">
It shares port 2222 with the other guests, so stop <code>vm-test</code> first.
</aside>

### 1. The folder, its key and the configuration

The binaries are the ones you built for the test image. Its first two build lines make the release keyd: the `DEBUG_EXPORT=1` keyd goes to a separate folder, and `apply.sh release` refuses a keyd that has the export.

```sh
cd <work>/GloveBox
mkdir -p ../vm-release/local
ssh-keygen -t ed25519 -N '' -f ../vm-release/id_ed25519
image/apply.sh ../vm-release release
cat policy/glovebox.secpol policy/glovebox-learned.secpol > ../vm-release/glovebox-release.secpol
```

### 2. Build the image

The options are the test image's, except `--secure-data=noexec` and the policy, which leaves out the test-launch rules:

```sh
cd ../vm-release
mkqnximage --type=qemu --arch=x86_64 --slm=yes --pathtrust=yes --secure-data=noexec \
    --secpol=secure --policy=$PWD/glovebox-release.secpol --ssh-ident=$PWD/id_ed25519.pub \
    --data-size=512 --ram=2G --clean --noprompt
```

Add `start.sh` and `ssh.sh`, with the same disks as `vm-test` (`DISK1=vault.img DISK2=keystore.img`). You don't need to make the disks: the check does.

### 3. Check it

From `&lt;work&gt;`:

```sh
GloveBox/demo/release-check.sh -y vm-release release-results
```

It does the following, in order:

1. Blanks the guest's two disks and boots it.
2. Checks that only auditd runs before provisioning (fail closed).
3. Provisions the car and reboots.
4. Checks what is missing and what root cannot do: the priority cap, no test type, sentryd refusing its test option, and no binary running from `/data` or `/tmp`.
5. Verifies the audit log and stops the guest.

It ends with `ALL 25 CHECKS PASSED`, and `release-results/` holds the transcript and the log.

## If something goes wrong
Duration: 0:02:00

**`start.sh`: "Could not open … resource temporarily unavailable"**

That guest is already running: QEMU holds a lock on its disks. Stop it first with `kill $(cat &lt;guest&gt;/output/qemu.pid)`.

**The demo says another guest answers on port 2222**

The other guest is running. Stop it; the demo starts the one it needs.

**The demo stops at once: "… is missing: build the host tools first"**

Build them with `make -f host.mk tools` in `GloveBox/`.

**`apply.sh`: "… not built"**

Build the QNX binaries again: every service and app, plus the `DEBUG_EXPORT=1` keyd.

**`apply.sh`: "… has no local/ folder"**

Make it first: `mkdir -p &lt;folder&gt;/local`.

**Only auditd runs on the guest**

The car is not provisioned, so it fails closed. The demo provisions it. To do it by hand, run `gb-provision.sh --yes` and reboot.

**gbconsole looks broken**

Make the terminal at least 120×35.

**`start.sh` says "VM did not come up", and `&lt;guest&gt;/output/qemu.out` shows "Can't mount /boot, /system, /data"**

QEMU adds a `parentCID=` line to `&lt;guest&gt;/output/disk-qemu.vmdk` on each start. After many starts, the 512-byte descriptor cuts off its last line, `RW &lt;sectors&gt; FLAT "disk-qemu" 0`. To fix it:

1. Stop the guest, and keep a copy of the file.
2. Put back one `parentCID=ffffffff` line and that last line. `&lt;sectors&gt;` is the size of `output/disk-qemu` divided by 512.

Rebuilding the image with `--clean` also resets the file.

## What you learned
Duration: 0:01:00

You built Glovebox for QNX 8.0 and ran it on QEMU. You saw these QNX features at work:

* **QNX security policy (secpol)**: every service and app has its own type, and the kernel, not the message, says who is calling.
* **libsecpolev**: the monitor reads the kernel's security events and locks the vaults when something looks wrong.
* **Resource managers and message passing**: each service is a `/dev` resource manager reached by `devctl` messages.
* **System Launch and Monitor (SLM)**: it starts the services in order and restarts them.
* **The Power-Safe filesystem's encryption domains**: one per driver, locked when the car is off.
* **The procnto priority cap and noexec mounts**: no app can outrun the monitor or run a dropped binary.

### Read more

* [JUDGE.md](https://github.com/RSM610/GloveBox/blob/main/JUDGE.md): what the demo proves, and its limits, stated plainly
* [ARCHITECTURE.md](https://github.com/RSM610/GloveBox/blob/main/ARCHITECTURE.md): diagrams of the services, the keys, a login and the handover
* [evidence/](https://github.com/RSM610/GloveBox/tree/main/evidence): the saved demo run, the release-image check and the target unit tests

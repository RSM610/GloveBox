#!/usr/bin/env python3
"""Apply the Dec 10 (results11) review to the merged stage 1 policy."""
import re, sys

SERVER_PROC = {'auditd_t', 'vaultd_t', 'keyd_t', 'sentryd_t'}
TEST_LAUNCH = {'test_t'}

src = open(sys.argv[1]).read().splitlines()
singles, blocks = [], []
i = 0
while i < len(src):
    ln = src[i]
    if ln.rstrip().endswith('{'):
        body = []
        i += 1
        while not src[i].startswith('};'):
            body.append(src[i].strip()); i += 1
        blocks.append([ln, body])
    elif ln.strip():
        singles.append(ln)
    i += 1

def btype(h):
    m = re.match(r'(allow_attach|allow_link|allow|class)\s+(\S+)', h)
    return m.group(2) if m else None

out = []
for h, body in blocks:
    t = btype(h)
    if t in TEST_LAUNCH:
        continue
    if t == 'untrusted_app_t':
        if 'self:ability' not in h:
            continue                      # fake attach, vault:contacts_read
        body = ['nonroot', 'channel_connect:random_t']
    if t in ('pipe_t', 'pipe_t__run') and body[:1] == ['nonroot']:
        body = [b for b in body if b != 'channel_connect:devb_t']  # FIFOs: test-launch file
        if body == ['nonroot']:
            continue
    if 'self:ability' in h:
        nb = []
        for it in body:
            name, _, vals = it.partition(':')
            if name == 'channel_connect':
                keep = [v for v in vals.split(',') if v not in SERVER_PROC]
                if not keep:
                    continue
                it = 'channel_connect:' + ','.join(keep)
            if t == 'sentryd_t' and name == 'trace':
                continue                  # glovebox.secpol, with nonroot
            if t == 'sentryd_t' and name == 'xprocess_query':
                it = 'xprocess_query:0,15,20-22,24-25,29-30,33-34,37-38,43-44,48,110-114,120-123'
            if t == 'user_root_t' and name in ('settypeid', 'spawn_setuid', 'spawn_setgid', 'signal'):
                continue                  # test-launch file
            nb.append(it)
        body = nb
        if body in ([], ['nonroot']):
            continue
    out.append((t, h, body))

decl = [s for s in singles if not s.startswith('ability iofunc/exec')]
types = [s for s in decl if s.startswith('type ')] + ['type default;']
rest = [s for s in decl if not s.startswith('type ')]

print("""# glovebox-learned.secpol - the rules secpolgenerate learned in stage 1
# (learn.sh, learn-tests.sh; results12, Dec 10), after the review in
# README.md. Compiled after glovebox.secpol into the secure image.
# Do not edit by hand: learn again.
#
# secpolgenerate kept its state across the stage 1 boots (learn-host.sh
# saves it before each one), so this is the last read (after the tests),
# reviewed by review.py (results12/stage1).
""")
for s in types: print(s)
print()
for s in rest:
    if not s.startswith(('derive_type', 'allow ')): print(s)
print()
seen = []
for t, _, _ in out:
    if t not in seen: seen.append(t)
for t in sorted(seen):
    print(f"# === Rules for type {t} ============")
    for tt, h, body in out:
        if tt != t: continue
        print(h)
        for it in body: print('    ' + it)
        print('};')
    for s in rest:
        if s.startswith('derive_type ' + t + ' '): print(s)
    if t == 'user_root_t':
        print('''# added in the review: "shutdown -S reboot" (after a handover, and after
# gb-provision.sh) locks its memory, signals every process and reboots.
# Stage 1 cannot learn it: shutdown runs after secpolgenerate has stopped.
allow user_root_t self:ability {
    mem_lock
    signal
    reboot
};''')
    print()

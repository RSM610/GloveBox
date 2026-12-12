#!/usr/bin/env python3
"""Union several secpolgenerate policy dumps (one per boot) into one.

Blocks are keyed by their header line plus, for self:ability blocks, whether
they start with nonroot. Items with a ':' list (xprocess_query:1,2-3) are
merged by name with their values unioned. Order: first-seen.
"""
import re, sys

def parse_vals(s):
    out = []
    for p in s.split(','):
        if p and p not in out:
            out.append(p)
    return out

def expand(vals):
    nums, other = set(), []
    for v in vals:
        m = re.fullmatch(r'(\d+)-(\d+)', v)
        if m and int(m.group(2)) - int(m.group(1)) < 100000:
            nums.update(range(int(m.group(1)), int(m.group(2)) + 1))
        elif v.isdigit():
            nums.add(int(v))
        else:
            other.append(v)
    return nums, other

def compress(nums):
    s = sorted(nums); out = []; i = 0
    while i < len(s):
        j = i
        while j + 1 < len(s) and s[j + 1] == s[j] + 1:
            j += 1
        out.append(str(s[i]) if i == j else f"{s[i]}-{s[j]}")
        i = j + 1
    return out

order, blocks, singles, sorder = [], {}, {}, []
for path in sys.argv[1:]:
    lines = open(path).read().splitlines()
    i = 0
    while i < len(lines):
        ln = lines[i]
        if ln.rstrip().endswith('{') and not ln.startswith('#'):
            body = []
            i += 1
            while not lines[i].startswith('};'):
                body.append(lines[i].strip()); i += 1
            key = (ln, bool(body) and body[0] == 'nonroot')
            if key not in blocks:
                blocks[key] = {}; order.append(key)
            b = blocks[key]
            for it in body:
                name, _, vals = it.partition(':')
                if name in ('mem_phys', 'clockset') or 'self:ability' not in ln:  # keep verbatim
                    name, vals = it, ''
                cur = b.setdefault(name, [])
                for v in parse_vals(vals):
                    if v not in cur:
                        cur.append(v)
        elif ln.startswith(('type ', 'ability ', 'derive_type ', 'allow ', 'class ')) and ln.rstrip().endswith(';'):
            if ln not in singles:
                singles[ln] = 1; sorder.append(ln)
        i += 1

for s in sorder:
    print(s)
print()
for key in order:
    print(key[0])
    for name, vals in blocks[key].items():
        if vals:
            nums, other = expand(vals)
            joined = other + compress(nums) if not other or nums else other
            if nums and other:
                joined = other + compress(nums)
            print(f"    {name}:{','.join(joined)}")
        else:
            print(f"    {name}")
    print("};")

# shellcheck shell=sh
# shellcheck disable=SC2034 # BIN, MARKERS and LAST_RC are for the scripts that source this file
# lib.sh - shared by baseline.sh and demo.sh (sourced, not run).
#
# Each script sets OUT (its evidence folder) and calls demo_start "$@"
# first: it runs the script again with everything it prints going to the
# terminal and to $OUT/transcript.txt (colours stripped there), and keeps
# the script's exit status.
#
# SPDX-License-Identifier: Apache-2.0

REPO=$(cd "$(dirname "$0")/.." && pwd)
BIN=${GB_HOST_BIN:-$REPO/build/host-cc-none/host}
MARKERS=$REPO/demo/markers.lst
AUTO=${GB_DEMO_AUTO:-0} # 1: no pauses (-y)
PACE=${GB_DEMO_PACE:-2} # seconds between steps when AUTO=1

demo_start() { # the script's own arguments
    if [ -z "${GB_DEMO_INNER:-}" ]; then
        mkdir -p "$OUT" || exit 2
        if [ -t 1 ]; then GB_DEMO_COLOR=1; else GB_DEMO_COLOR=0; fi
        export GB_DEMO_COLOR GB_DEMO_AUTO="$AUTO" GB_DEMO_INNER=1
        rm -f "$OUT/.status"
        "$0" "$@" 2>&1 | tee "$OUT/transcript.raw"
        sed 's/\x1b\[[0-9;]*m//g' "$OUT/transcript.raw" > "$OUT/transcript.txt" &&
            rm -f "$OUT/transcript.raw"
        st=$(cat "$OUT/.status" 2>/dev/null || echo 2)
        rm -f "$OUT/.status"
        exit "$st"
    fi
    : > "$OUT/checks.txt"
}

# What was run, for the evidence: the commit, whether the tree had changes,
# and the sha256 of the guest's boot image, the target binaries the images
# were built from and the host tools. Paths are relative (no home folder).
build_info() { # guest folder
    {
        echo "date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
        if c=$(git -C "$REPO" rev-parse HEAD 2> /dev/null); then
            echo "commit: $c"
            if [ -z "$(git -C "$REPO" status --porcelain 2> /dev/null)" ]; then
                echo "tree: clean"
            else
                echo "tree: has uncommitted changes"
            fi
        else
            echo "commit: none (not a git checkout)"
        fi
        echo "guest boot image ($(basename "$1")/output/ifs.bin):"
        (cd "$1" && sha256sum output/ifs.bin) | sed 's/^/  /'
        echo "target binaries and host tools:"
        (cd "$REPO" && sha256sum build/qnx-x86_64/bin/* build/qnx-x86_64-debug-export/bin/* \
            build/host-cc-none/host/gbverify/gbverify build/host-cc-none/host/gbcarve/gbcarve \
            build/host-cc-none/host/gbconsole/gbconsole 2> /dev/null) |
            sed 's/^/  /'
        # The hardening each target binary was linked with (the .mk files
        # ask for it explicitly), read back with the host's readelf.
        echo "target binary hardening (readelf):"
        for b in "$REPO"/build/qnx-x86_64/bin/* "$REPO"/build/qnx-x86_64-debug-export/bin/*; do
            [ -f "$b" ] || continue
            pie=no now=no relro=no ssp=no fort=no
            readelf -h "$b" 2> /dev/null | grep -q 'Type: *DYN' && pie=yes
            readelf -d "$b" 2> /dev/null | grep -q 'BIND_NOW' && now=yes
            readelf -l "$b" 2> /dev/null | grep -q 'GNU_RELRO' && relro=yes
            readelf -s "$b" 2> /dev/null | grep -q '__stack_chk_fail' && ssp=yes
            readelf -s "$b" 2> /dev/null | grep -E '__[a-z0-9]+_chk\b' | grep -qv '__stack_chk' && fort=yes
            echo "  ${b#"$REPO"/}: PIE $pie, RELRO $relro, BIND_NOW $now, stack protector $ssp, fortified calls $fort"
        done
    } > "$OUT/build-info.txt"
}

if [ "${GB_DEMO_COLOR:-0}" = 1 ]; then
    C_HEAD='\033[1;36m' C_NOTE='\033[2m' C_CMD='\033[33m' C_OK='\033[1;32m' C_BAD='\033[1;31m' C_OFF='\033[0m'
else
    C_HEAD='' C_NOTE='' C_CMD='' C_OK='' C_BAD='' C_OFF=''
fi

# A chapter heading, and lines of plain explanation under it.
chapter() { printf '\n%b==== %s ====%b\n' "$C_HEAD" "$*" "$C_OFF"; }
say() { printf '%b%s%b\n' "$C_NOTE" "$*" "$C_OFF"; }

# Wait for Enter (from the terminal, not stdin), or PACE seconds with -y.
pause() {
    if [ "$AUTO" = 1 ]; then
        sleep "$PACE"
    else
        printf '%b   [Enter] to go on%b ' "$C_NOTE" "$C_OFF"
        read -r _ < /dev/tty || true
    fi
}

# Run a command on a guest, showing it as typed there. $SSH is the guest's
# ssh.sh; CAR_PRE, if set, is run first but not shown (demo.sh loads
# car-env.sh with it). The output goes to the terminal and to LAST. Each
# command is a new ssh session and its processes; CAR_GAP seconds after it
# keep the demo's own shell under sentryd's flood rule (R11).
car() {
    printf '%bcar# %s%b\n' "$C_CMD" "$*" "$C_OFF"
    LAST=$("$SSH" "${CAR_PRE:-}$*" 2>&1)
    LAST_RC=$?
    [ -n "$LAST" ] && printf '%s\n' "$LAST"
    sleep "${CAR_GAP:-1}"
    return 0
}

# A host command, shown and run the same way.
host() {
    printf '%bhost$ %s%b\n' "$C_CMD" "$*" "$C_OFF"
    LAST=$("$@" 2>&1)
    LAST_RC=$?
    [ -n "$LAST" ] && printf '%s\n' "$LAST"
    return 0
}

# Record a check: name, then 0 (it held) or anything else.
FAILS=0
check() { # name result
    if [ "$2" = 0 ]; then
        printf '%b   PASS%b %s\n' "$C_OK" "$C_OFF" "$1"
        echo "PASS $1" >> "$OUT/checks.txt"
    else
        printf '%b   FAIL%b %s\n' "$C_BAD" "$C_OFF" "$1"
        echo "FAIL $1" >> "$OUT/checks.txt"
        FAILS=$((FAILS + 1))
    fi
}
# The last output contains / does not contain a string.
has() { case "$LAST" in *"$1"*) return 0 ;; *) return 1 ;; esac; }
check_has() { has "$2"; check "$1" $?; }
check_not() { if has "$2"; then check "$1" 1; else check "$1" 0; fi; }

demo_end() {
    echo
    if [ "$FAILS" = 0 ]; then
        printf '%bALL %s CHECKS PASSED%b  (evidence in %s)\n' "$C_OK" \
            "$(grep -c . "$OUT/checks.txt")" "$C_OFF" "$OUT"
        echo 0 > "$OUT/.status"
    else
        printf '%b%s CHECK(S) FAILED%b  (see %s/checks.txt)\n' "$C_BAD" "$FAILS" "$C_OFF" "$OUT"
        echo 1 > "$OUT/.status"
    fi
}

# Guests: each folder has start.sh, ssh.sh and output/qemu.pid. Both
# guests forward ssh to the same host port, so only one runs at a time.
guest_running() { [ -f "$1/output/qemu.pid" ] && kill -0 "$(cat "$1/output/qemu.pid")" 2>/dev/null; }
guest_start() { # folder
    guest_running "$1" && return 0
    if "$1/ssh.sh" true 2>/dev/null; then
        echo "another guest answers on the ssh port; stop it first" >&2
        return 1
    fi
    "$1/start.sh" > /dev/null || return 1
}
guest_stop() { # folder
    guest_running "$1" || return 0
    pid=$(cat "$1/output/qemu.pid")
    "$1/ssh.sh" sync > /dev/null 2>&1
    kill "$pid" 2>/dev/null
    i=0
    while kill -0 "$pid" 2>/dev/null; do
        i=$((i + 1))
        [ $i -gt 30 ] && return 1
        sleep 1
    done
}

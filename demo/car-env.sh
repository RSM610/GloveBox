# shellcheck shell=sh
# car-env.sh - loaded on the car before each of demo.sh's commands
# (demo.sh copies it to /data/gb/car-env.sh). Short names for launching a
# program under the type and user it has in the image, so the commands the
# demo shows read like what they do.
#
# SPDX-License-Identifier: Apache-2.0

ui() { on -T ui_t -u 122:122 "$@"; }                       # the head unit's UI
nav() { on -T navapp_t -u 120:120 "$@"; }                  # the navigation app
phone() { on -T phonesync_t -u 121:121 "$@"; }             # the phone-sync app
untrusted() { on -T untrusted_app_t -u 123:123 "$@"; }     # a downloaded app
as_keyd() { on -T keyd_t -u 112:112 "$@"; }                # keyd's identity, if it were compromised (S7)

# Secrets go to gbctl on its input, one per line, never on the command line.
secrets() { printf '%s\n' "$@"; }

# Log a driver in with the right secrets. Right after a start keyd answers
# EBUSY until vaultd has locked every vault, and vaultd takes logins only
# once sentryd is healthy, so this tries for up to 60 s.
signin() { # driver pin fob share (not "login": ksh aliases it to "exec login")
    i=0
    while [ $i -lt 30 ]; do
        out=$(secrets "$2" "$3" "$4" | ui gbctl login "$1" phone 2>&1)
        case "$out" in *result=ok*) echo "$out"; return 0 ;; esac
        i=$((i + 1))
        sleep 2
    done
    echo "$out (gave up after 60 s)"
    return 1
}

# Wait (up to 90 s) until SLM has started the five Glovebox services.
services() {
    i=0
    while [ $i -lt 45 ]; do
        n=$(pidin -f a_n 2>/dev/null | grep -cE "(auditd|vaultd|keyd|canaryd|sentryd)_t")
        [ "$n" -ge 5 ] && break
        i=$((i + 1))
        sleep 2
    done
    pidin -f a_n | grep -E "(auditd|vaultd|keyd|canaryd|sentryd|gbmaint)_t"
    [ "$n" -ge 5 ]
}

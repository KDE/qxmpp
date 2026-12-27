#!/bin/bash
# SPDX-FileCopyrightText: 2026 Linus Jahn <lnj@kaidan.im>
#
# SPDX-License-Identifier: CC0-1.0
# temporary: find processes that hang the macOS CI test step
builddir="$(cd "$2" && pwd)"
logdir="$builddir/../../../../../../logs/watchdog"
log="$logdir/watchdog.txt"
reports="$HOME/Library/Logs/DiagnosticReports"

secs() {
    # [[dd-]hh:]mm:ss -> seconds
    awk -v t="$1" 'BEGIN { d = 0; if (index(t, "-")) { split(t, a, "-"); d = a[1]; t = a[2] } n = split(t, p, ":"); s = 0; for (i = 1; i <= n; i++) s = s * 60 + p[i]; print d * 86400 + s }'
}

watch() {
    local start=$(date +%s) dumped=0
    echo "$(date +%T) watchdog started, ctest pid $PPID" >> "$log"
    while [ $(( $(date +%s) - start )) -lt 2400 ]; do
        sleep 20
        ps -axo pid=,ppid=,etime=,command= | while read -r pid ppid etime cmd; do
            case "$cmd" in
                *"$builddir"*|*gst-plugin-scanner*|*tst_*) ;;
                *) continue ;;
            esac
            case "$cmd" in *macos-watchdog*) continue ;; esac
            if [ "$(secs "$etime")" -gt 240 ]; then
                {
                    echo "$(date +%T) HUNG pid=$pid ppid=$ppid etime=$etime"
                    echo "    cmd: $cmd"
                    echo "    parent: $(ps -o command= -p $ppid)"
                    ps -M -p $pid
                    lsof -p $pid 2>/dev/null | grep -E "PIPE|FIFO|unix" | head -20
                } >> "$log" 2>&1
                kill -ABRT $pid
                sleep 5
                kill -KILL $pid 2>/dev/null
            fi
        done
        if [ $dumped = 0 ] && [ $(( $(date +%s) - start )) -gt 360 ]; then
            dumped=1
            { echo "$(date +%T) process list after 6 min:"; ps -axo pid,ppid,etime,command | grep -E "tst_|gst|ctest|craft" | grep -v grep; } >> "$log" 2>&1
        fi
        # stop once ctest is gone
        kill -0 $1 2>/dev/null || break
    done
    echo "$(date +%T) watchdog stopped" >> "$log"
}

case "$1" in
start)
    mkdir -p "$logdir"
    nohup bash "$0" run "$2" $PPID < /dev/null > /dev/null 2>&1 &
    echo "watchdog started"
    ;;
run)
    watch $3
    ;;
report)
    sleep 2
    cat "$log" 2>/dev/null
    ls -t "$reports" 2>/dev/null | head -10
    for f in $(ls -t "$reports"/tst_* "$reports"/gst* 2>/dev/null | head -3); do
        cp "$f" "$logdir/"
        echo "===== $f"
        head -c 20000 "$f"
    done
    # fail so ctest prints the output
    grep -q HUNG "$log" 2>/dev/null && exit 1
    exit 0
    ;;
esac

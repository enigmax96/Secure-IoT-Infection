#!/bin/sh

LOG_SERVER="192.168.2.1"
LOG_PORT=6789
TMP="/tmp/dmesg_lines_seen"
[ -f "$TMP" ] || echo 0 > "$TMP"

while true; do
    LAST_LINE=$(cat "$TMP")
    LINE_COUNT=$(dmesg | wc -l)
    NEXT_LINE=$((LAST_LINE + 1))

    if [ "$LINE_COUNT" -gt "$LAST_LINE" ]; then
        dmesg | tail -n +"$NEXT_LINE" | while read line; do
            echo "$(date '+%Y-%m-%d %H:%M:%S') $line"
        done | nc "$LOG_SERVER" "$LOG_PORT"
        echo "$LINE_COUNT" > "$TMP"
    fi

    sleep 5
done
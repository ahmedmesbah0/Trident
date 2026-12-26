#!/bin/sh
set -euC
test "$(hostname -s | tr a-z A-Z)" = LIN01
case "$1" in before|after) ;; *) exit 2;; esac
LC_ALL=C TZ=UTC vmstat -w -t 1 61 > "LIN01-$1.txt"

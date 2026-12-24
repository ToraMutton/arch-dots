#!/bin/bash
set -eu
cd -- "$(dirname -- "$0")"
exec sudo /bin/sh -ec '
    install -Dm644 "$1/keyboard-watch.py" /usr/local/lib/keyboard-watch.py
    install -Dm644 "$1/keyboard-watch.service" /etc/systemd/system/keyboard-watch.service
    systemctl daemon-reload
    systemctl enable keyboard-watch.service
    systemctl restart keyboard-watch.service
' sh "$PWD"

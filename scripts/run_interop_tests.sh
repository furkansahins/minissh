#!/usr/bin/env bash
set -euo pipefail

BUILD_DIR="${1:-build/linux-debug}"
PORT=2244
KEY_FILE="/tmp/minissh_interop_ed25519"
KH_FILE="/tmp/minissh_interop_known_hosts"
SRV_LOG="/tmp/minissh_interop_server.log"

rm -f "$KEY_FILE" "$KEY_FILE.pub" "$KH_FILE" "$SRV_LOG"
ssh-keygen -t ed25519 -N "" -f "$KEY_FILE" >/dev/null

"${BUILD_DIR}/minisshd" "$PORT" "$KEY_FILE.pub" >"$SRV_LOG" 2>&1 &
SRV_PID=$!
trap 'kill "$SRV_PID" 2>/dev/null || true; rm -f "$KEY_FILE" "$KEY_FILE.pub" "$KH_FILE"' EXIT

sleep 0.5

echo "[1/3] OpenSSH client -> minisshd (Ed25519 exec + exit code)"
set +e
OUT=$(ssh -p "$PORT" -i "$KEY_FILE" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null test@127.0.0.1 "echo OPENSSH_OK && exit 9")
RC=$?
set -e
if [[ "$OUT" != *"OPENSSH_OK"* || "$RC" -ne 9 ]]; then
    echo "FAIL: OpenSSH -> minisshd (out='$OUT', rc=$RC)"
    exit 1
fi
echo "PASS"

echo "[2/3] OpenSSH client -> minisshd (wrong password rejection)"
set +e
ssh -p "$PORT" -o PreferredAuthentications=password -o PubkeyAuthentication=no -o NumberOfPasswordPrompts=1 -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null test@127.0.0.1 "echo SHOULD_FAIL" 2>/dev/null
RC=$?
set -e
if [[ "$RC" -eq 0 ]]; then
    echo "FAIL: unauthenticated connection unexpectedly succeeded"
    exit 1
fi
echo "PASS"

echo "[3/3] MiniSSH client -> minisshd (Ed25519 + TOFU + exec + exit code)"
set +e
OUT2=$("${BUILD_DIR}/minissh" -y -p "$PORT" -i "$KEY_FILE" -k "$KH_FILE" test@127.0.0.1 "echo MINISSH_OK && exit 5")
RC2=$?
set -e
if [[ "$OUT2" != *"MINISSH_OK"* || "$RC2" -ne 5 ]]; then
    echo "FAIL: minissh -> minisshd (out='$OUT2', rc=$RC2)"
    exit 1
fi
echo "PASS"

echo "All automated interop checks passed!"

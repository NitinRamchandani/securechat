#!/usr/bin/env bash
# Starts a server and two clients in one terminal to demonstrate fan-out.
# Requires tmux.
set -euo pipefail
cd "$(dirname "$0")/.."

command -v tmux >/dev/null || { echo "tmux required"; exit 1; }
[ -d build/classes ] || ./scripts/build.sh

SESSION=securechat-demo
tmux kill-session -t "$SESSION" 2>/dev/null || true
tmux new-session  -d -s "$SESSION" -n demo \
  "java -cp build/classes com.securechat.server.ChatServer -v; read"
sleep 4
tmux split-window -t "$SESSION" -h \
  "java -cp build/classes com.securechat.client.ConsoleClient --user alice --room dev; read"
tmux split-window -t "$SESSION" -v \
  "java -cp build/classes com.securechat.client.ConsoleClient --user bob --room dev; read"
tmux select-layout -t "$SESSION" tiled
tmux attach -t "$SESSION"

#!/bin/sh
# sharkui-run - open the sharkctl UI, starting the local server if needed.
#
# Two things this must survive, learned the hard way:
#   * a desktop launch has a minimal PATH that does NOT include ~/.local/bin,
#     so never call `sharkctl` by name - resolve siblings of $0 instead.
#   * a port may still be held by a starting server, so poll for health
#     instead of binding and dying with "address already in use".
set -eu

DIR="$(cd "$(dirname "$0")" && pwd)"
PORT="${SHARKUI_PORT:-8765}"
URL="http://127.0.0.1:$PORT/"
LOG="${TMPDIR:-/tmp}/sharkui.log"

healthy() { curl -sf --max-time 1 "${URL}api/ping" >/dev/null 2>&1; }

open_it() {
    if command -v xdg-open >/dev/null 2>&1; then
        exec xdg-open "$URL"
    elif command -v open >/dev/null 2>&1; then
        exec open "$URL"
    else
        echo "$URL"
    fi
}

# already serving?
i=0
while [ "$i" -lt 5 ]; do
    healthy && open_it
    i=$((i + 1)); sleep 0.2
done

# start it: systemd user unit if installed, else a detached process
if command -v systemctl >/dev/null 2>&1 &&
   systemctl --user list-unit-files 2>/dev/null | grep -q '^sharkui\.service'; then
    systemctl --user start sharkui.service >/dev/null 2>&1 || true
else
    ( setsid "$DIR/sharkweb.py" --no-browser --port "$PORT" >"$LOG" 2>&1 & ) || true
fi

i=0
while [ "$i" -lt 40 ]; do
    healthy && open_it
    i=$((i + 1)); sleep 0.2
done

echo "sharkui did not answer on $URL" >&2
[ -f "$LOG" ] && { echo "--- $LOG ---" >&2; tail -20 "$LOG" >&2; }
echo "try: $DIR/sharkweb.py --port $PORT   (foreground, shows errors)" >&2
exit 1

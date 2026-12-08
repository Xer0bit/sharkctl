#!/bin/sh
# sharkui-run - open the sharkctl UI, starting the local server if needed.
#
# Hard-won portability rules:
#   * macOS DOES NOT HAVE `setsid`. A Linux-only spawn command on the fallback
#     path means the launcher fails on the one platform that has no systemd to
#     fall back to. Use nohup there.
#   * a desktop launch has a minimal PATH without ~/.local/bin, so never call
#     `sharkctl` by name - resolve siblings of $0.
#   * a port may be held by a half-started server; poll for health, and if it
#     never answers, move to the next port instead of dying.
set -eu

DIR="$(cd "$(dirname "$0")" && pwd)"
BASE_PORT="${SHARKUI_PORT:-8765}"
LOG="${TMPDIR:-/tmp}/sharkui.log"
PIDS=""

url_for() { echo "http://127.0.0.1:$1/"; }

healthy() {
    curl -sf --max-time 1 "$(url_for "$1")api/ping" >/dev/null 2>&1
}

open_it() {
    _u="$(url_for "$1")"
    if command -v xdg-open >/dev/null 2>&1; then
        exec xdg-open "$_u"
    elif command -v open >/dev/null 2>&1; then
        exec open "$_u"
    else
        # no browser opener (minimal PATH): print the URL and succeed rather
        # than exec'ing a shell builtin, which exits 127
        echo "$_u"
        exit 0
    fi
}

wait_healthy() {          # port, tries
    _p="$1"; _n="$2"; _i=0
    while [ "$_i" -lt "$_n" ]; do
        healthy "$_p" && return 0
        _i=$((_i + 1)); sleep 0.2
    done
    return 1
}

spawn() {                 # port
    _p="$1"
    # macOS/setsid-free fallback: nohup ignores SIGHUP, so the server outlives
    # the caller. `setsid` is used when present to leave the session entirely.
    if [ "${SHARKUI_FORCE_NOHUP:-0}" = "1" ] || ! command -v setsid >/dev/null 2>&1; then
        ( nohup "$DIR/sharkweb.py" --no-browser --port "$_p" >"$LOG" 2>&1 & )
    else
        ( setsid "$DIR/sharkweb.py" --no-browser --port "$_p" >"$LOG" 2>&1 & )
    fi
}

# 1. already serving on any candidate port?
for p in "$BASE_PORT" 8766 8767; do
    if healthy "$p"; then open_it "$p"; fi
done

# 2. Linux: systemd user unit (it owns the port and restarts on failure)
if command -v systemctl >/dev/null 2>&1 &&
   systemctl --user list-unit-files 2>/dev/null | grep -q '^sharkui\.service'; then
    systemctl --user start sharkui.service >/dev/null 2>&1 || true
    if wait_healthy "$BASE_PORT" 40; then open_it "$BASE_PORT"; fi
fi

# 3. spawn directly, moving on if a port is taken
for p in "$BASE_PORT" 8766 8767; do
    spawn "$p"
    if wait_healthy "$p" 40; then open_it "$p"; fi
done

echo "sharkui did not answer on $(url_for "$BASE_PORT")" >&2
[ -f "$LOG" ] && { echo "--- $LOG ---" >&2; tail -20 "$LOG" >&2; }
echo "run it in the foreground to see the error:" >&2
echo "  python3 $DIR/sharkweb.py --no-browser --port $BASE_PORT" >&2
echo "on macOS also check System Settings > Privacy & Security > Input Monitoring" >&2
exit 1

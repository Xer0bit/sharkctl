#!/bin/sh
# sharkctl installer - Linux and macOS. No dependencies beyond python3.
set -eu

PREFIX="${PREFIX:-$HOME/.local/bin}"
SRC="$(cd "$(dirname "$0")" && pwd)"
PLATFORM="$(uname -s)"

echo "platform : $PLATFORM"
echo "install  : $PREFIX"

mkdir -p "$PREFIX"

for f in sharkcore.py sharkctl.py sharkweb.py; do
    install -m 644 "$SRC/$f" "$PREFIX/$f"
done
install -m 755 "$SRC/sharkctl.py" "$PREFIX/sharkctl.py"
install -m 755 "$SRC/sharkweb.py" "$PREFIX/sharkweb.py"

ln -sf "$PREFIX/sharkctl.py" "$PREFIX/sharkctl"
ln -sf "$PREFIX/sharkweb.py" "$PREFIX/sharkui"
ln -sf "$PREFIX/sharkweb.py" "$PREFIX/sharkweb"

echo "installed: sharkctl, sharkui (browser UI), sharkweb"

case "$PLATFORM" in
Linux)
    if [ -d /etc/udev/rules.d ] && command -v udevadm >/dev/null 2>&1; then
        if [ "$(id -u)" = 0 ]; then
            printf '%s\n' \
              'SUBSYSTEM=="hidraw", ATTRS{idVendor}=="1d57", ATTRS{idProduct}=="fa60", TAG+="uaccess", MODE="0660"' \
              'SUBSYSTEM=="hidraw", ATTRS{idVendor}=="1d57", ATTRS{idProduct}=="fa61", TAG+="uaccess", MODE="0660"' \
              > /etc/udev/rules.d/70-sharkctl.rules
            udevadm control --reload && udevadm trigger --subsystem-match=hidraw
            echo "udev     : rule installed"
        else
            echo "udev     : run once with sudo to allow non-root access:"
            echo "           sudo sh $SRC/install.sh"
        fi
    fi
    if ! printf '%s' "$PATH" | grep -q "$PREFIX"; then
        echo "note     : add to PATH ->  export PATH=\"$PREFIX:\$PATH\""
    fi
    ;;
Darwin)
    echo
    echo "macOS notes:"
    echo "  1. python3 must exist (Xcode CLT, Homebrew, or python.org)."
    echo "     Tk is NOT needed - the UI is a browser page."
    echo "  2. Grant Input Monitoring to your terminal (and to python3):"
    echo "     System Settings > Privacy & Security > Input Monitoring"
    echo "     Without it, opening the HID device fails and you get 'no device'."
    echo "  3. Optional but better:  python3 -m pip install hidapi"
    echo "     It enables live input events (battery/DPI heartbeats) via IOKit."
    if ! printf '%s' "$PATH" | grep -q "$PREFIX"; then
        echo "  4. add to PATH ->  export PATH=\"$PREFIX:\$PATH\""
    fi
    ;;
*)
    echo "unknown platform - the simulator still works: SHARK_SIM=1 sharkui"
    ;;
esac

echo
echo "verify   : sharkctl selftest      (runs on the simulator, no hardware)"
echo "open UI  : sharkui                (browser UI on 127.0.0.1)"
echo "read hw  : sharkctl info"

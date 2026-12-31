#!/bin/sh
# Guest-only destructive control for disposable User-mode Linux initramfs.
# The guest bootstrap starts an isolated user manager and copies MyPass units
# into /work/units. Never connect to the operator's user manager.
set -eu
test "$(uname -m)" = x86_64
test -d /proc/1
test "$(cat /proc/1/comm)" = init
test "$(cat /proc/sys/kernel/hostname)" = mypass-registry-guest
test "$(id -u)" = 1000
test "$HOME:$XDG_RUNTIME_DIR:$XDG_DATA_HOME" = /work:/work:/work
test "$SYSTEMD_UNIT_PATH" = /work/units:/usr/lib/systemd/user
test "$DBUS_SESSION_BUS_ADDRESS" = unix:path=/work/bus
test -f /work/units/mypass.socket
test ! -e /work/mypass/personal
ctl() { systemctl --user "$@"; }
socket=/work/mypass/registry.sock
probe() {
    ctl is-active mypass.socket
    test "$(stat -c %i "$socket")" = "$original"
    test "$(mypass registry list)" = '{"vaults":[],"selected":null,"remembered_unavailable":false}'
    echo "PASS $1"
}
original=$(stat -c %i "$socket")
probe cold
for trial in 1 2; do
    for unit in mypass.socket mypass.service; do
        cp "/usr/lib/systemd/user/$unit" /work/units/replacement
        mv /work/units/replacement "/work/units/$unit"
    done
    ctl daemon-reload
    probe "active reload $trial"
done
sleep 16
test "$(ctl is-active mypass.service)" = inactive
ctl daemon-reload
probe idle-reload
sleep 16
test "$(ctl is-active mypass.service)" = inactive
# Negative control. A different listener during reload cannot inherit
# the old descriptor. Restore the original file before probing again.
sed 's|%t/mypass/registry.sock|%t/mypass/other.sock|' /usr/lib/systemd/user/mypass.socket >/work/units/mypass.socket
ctl daemon-reload
cp /usr/lib/systemd/user/mypass.socket /work/units/mypass.socket
ctl daemon-reload
ctl is-active mypass.socket
if mypass registry list >/dev/null; then
    echo "Manager preserved or recovered the changed listener"
else
    echo "Reproduced active socket without listener"
    test "$(ctl is-active mypass.service)" = inactive
    ctl restart mypass.socket
    original=$(stat -c %i "$socket")
    probe targeted-recovery
fi
echo "PASS registry lifecycle"

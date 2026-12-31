#!/usr/bin/env bash
# Debian 13 x86_64. Requires a trusted staged MyPass ELF, its installed
# dependency set, linux.uml, busybox-static, cpio and systemd 257.
set -euo pipefail
umask 077
base=$(cd "$(dirname "$0")/.." && pwd)
binary=$(realpath "${1:?trusted MyPass release binary required}")
test -x "$binary" && test "$(id -u)" != 0 || exit 1
kernel=$(command -v linux.uml)
busybox=$(command -v busybox)
dir=$(mktemp -d)
trap 'rm -rf -- "$dir"' EXIT
root=$dir/guest
mkdir -p "$root"/{dev,proc,sys,run,tmp,bin,etc,work,usr/bin,usr/lib/systemd/user}
printf 'root:x:0:0::/:/bin/sh\nqa:x:1000:1000::/work:/bin/sh\n' >"$root/etc/passwd"
printf 'root:x:0:\nqa:x:1000:\n' >"$root/etc/group"
printf '11111111111111111111111111111111\n' >"$root/etc/machine-id"
cp "$base"/desktop/service/mypass.{socket,service} "$root/usr/lib/systemd/user/"
cp -L /usr/lib/systemd/user/{sockets.target,basic.target,app.slice,shutdown.target,paths.target,timers.target} "$root/usr/lib/systemd/user/"
cp "$base/packaging/test-registry-reload.sh" "$root/lifecycle"
cp "$busybox" "$root/bin/busybox"
for f in /usr/lib/systemd/{systemd,systemd-executor} /usr/bin/{systemctl,dbus-daemon} /bin/{sh,sleep,ls,stat,cat} /usr/bin/{touch,sed}; do
    cp -L --parents "$f" "$root"
    env -u LD_LIBRARY_PATH ldd "$f" | awk '/=> \//{print $3}' | xargs -r cp -L --parents -t "$root"
done
cp -L --parents /lib64/ld-linux-x86-64.so.2 "$root"
cp "$binary" "$root/usr/bin/mypass"
ldd "$binary" | awk '/=> \//{print $3} /not found/{exit 1}' | xargs -r cp -L -t "$root/usr/lib/"
cat >"$root/etc/bus.conf" <<'GUEST'
<busconfig><type>session</type><listen>unix:path=/work/bus</listen><auth>EXTERNAL</auth>
<policy context="default"><allow send_destination="*"/><allow receive_sender="*"/><allow own="*"/></policy></busconfig>
GUEST
cat >"$root/init" <<'GUEST'
#!/bin/busybox sh
export PATH=/usr/bin:/bin
/bin/busybox --install -s /bin
mount -t proc proc /proc
mount -t tmpfs -o size=64M tmpfs /run
mkdir -p /run/systemd/system
mount -t tmpfs -o size=64M tmpfs /work
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
mount -t cgroup2 none /sys/fs/cgroup
mkdir /sys/fs/cgroup/qa
chown -R 1000:1000 /sys/fs/cgroup/qa /work
chmod 700 /work
echo $$ >/sys/fs/cgroup/qa/cgroup.procs
chmod 600 /dev/console; chown 1000:1000 /dev/console
hostname mypass-registry-guest
echo BEGIN-QA
su -s /bin/sh qa -c /manager
echo END-QA
poweroff -f
GUEST
cat >"$root/manager" <<'GUEST'
#!/bin/sh
export HOME=/work XDG_RUNTIME_DIR=/work XDG_DATA_HOME=/work SYSTEMD_UNIT_PATH=/usr/lib/systemd/user LD_LIBRARY_PATH=/usr/lib PATH=/usr/bin:/bin
umask 077
mkdir /work/units; cp /usr/lib/systemd/user/mypass.* /work/units/; export SYSTEMD_UNIT_PATH=/work/units:/usr/lib/systemd/user
export DBUS_SESSION_BUS_ADDRESS=unix:path=/work/bus
dbus-daemon --fork --config-file=/etc/bus.conf
SYSTEMD_LOG_LEVEL=info /usr/lib/systemd/systemd --user --log-target=console --unit=mypass.socket &
sleep 3
cat /proc/1/comm; uname -m; /lifecycle
GUEST
chmod +x "$root"/{init,manager,lifecycle}
chmod -R a+rX "$root"
(cd "$root" && find . -print0 | cpio --null -o -H newc --owner=0:0) >"$dir/initrd"
# No host disks, network adapters, shared mounts, session environment or user bus.
cd "$dir"
env -i PATH=/usr/bin:/bin HOME="$dir" TMPDIR="$dir" timeout 200 "$kernel" mem=768M \
    initrd="$dir/initrd" con0=fd:0,fd:1 con=null ssl=null panic=1 2>&1 | tee "$dir/boot"
grep -q '^PASS registry lifecycle' "$dir/boot"

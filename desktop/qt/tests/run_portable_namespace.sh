#!/usr/bin/env bash
# Private test only: exact candidate package paths, synthetic source, isolated
# process/network/IPC/mount namespace. Root is used only for owned staging,
# mounts, loopback and negative root dispatch; all vault/browser work UID1000.
set -euo pipefail
[[ ($# == 2 || $# == 3 || $# == 4 || $# == 5) && $(id -u) == 1000 ]]
source_root=$(realpath "$1"); built=$(realpath "$2")
[[ -f "$built/bin/mypass" && -f "$built/bin/mypass-qt-check" && -f "$built/lib/mypass/libmypass_ui.so" && -f "$built/lib/mypass/libmypass_core.so" ]]
[[ -f "$source_root/desktop/qt/tests/synthetic_bitwarden_cli.c" ]]
parent=$(dirname "$(dirname "$source_root")")
if [[ $# -ge 3 ]];then
  fixture=$(realpath "$3")
  [[ $(dirname "$fixture") == "$parent" && $(basename "$fixture") == mypass-check.* && $(stat -c '%u:%a' "$fixture") == 1000:700 ]]
  # A previous synthetic completion terminates the next actual server in
  # its first 100ms poll. Require an explicit clean fixture generation.
  if [[ -e "$fixture/runtime/portable-fixture-ready" || -e "$fixture/runtime/portable-fixture-done" ]];then
    echo "Retire the previous owned synthetic ready/done markers before retry." >&2;exit 1
  fi
  if [[ $# == 5 ]];then
    [[ ($5 == --verify-only || $5 == --browser-only || $5 == --edit-only) && -f "$fixture/data/mypass/personal/vault.mypass" && $(stat -c '%u:%a' "$fixture/data/mypass/personal/vault.mypass") == 1000:600 ]]
    [[ -f "$fixture/portable-tty-import.receipt" && $(sha256sum "$fixture/data/mypass/personal/vault.mypass"|cut -d' ' -f1) == $(cat "$fixture/portable-tty-import.receipt") ]]
  else [[ ! -e "$fixture/data/mypass" ]];fi
  [[ -f "$fixture/synthetic/bw" && -f "$fixture/synthetic/bitwarden-cli.sha256" ]]
  [[ $(sha256sum "$fixture/synthetic/bw"|cut -d' ' -f1) == $(cat "$fixture/synthetic/bitwarden-cli.sha256") ]]
else
  fixture=$(mktemp -d "$parent/mypass-check.XXXXXXXX")
  chmod 700 "$fixture"
  mkdir -m700 "$fixture"/{data,runtime,home,config,cache,tmp,state,synthetic,stage,etc}
  # Test key only. Neither official source nor actual user vault is accessible.
  python3 -I -B "$source_root/desktop/qt/tests/make_portable_fixture_items.py" "$fixture/synthetic"
  cc -std=c11 -O2 -Wall -Wextra -Werror "$source_root/desktop/qt/tests/synthetic_bitwarden_cli.c" -o "$fixture/synthetic/bw"
  sha256sum "$fixture/synthetic/bw"|cut -d' ' -f1 >"$fixture/synthetic/bitwarden-cli.sha256"
fi
root_verified=0; verify_only=0
if [[ $# -ge 4 ]];then
  [[ $4 == --root-denied ]]
  grep -Fxq 'PASS isolated root resume rejects actual unprivileged wrong executable socket peer before keyring' "$fixture"/native-namespace*.log
  root_verified=1
fi
if [[ $# == 5 ]];then
  verify_only=1
  if [[ $5 == --browser-only ]];then
    grep -Fxq 'Portable native fill verified: ordinary=1 imported=1' "$fixture"/native-namespace*.log
    grep -Fxq 'Portable native passkey verified: callback=1 signature=1' "$fixture"/native-namespace*.log
    verify_only=2
  elif [[ $5 == --edit-only ]];then
    verify_only=3
  fi
fi
# Exact bytes copied into a removable owned test directory, not host system paths.
stage="$fixture/stage"
# Restore ownership even on failure; no enduring root-only files in user workspace.
trap 'sudo -n chown -R 1000:1000 -- "$stage"' EXIT
sudo -n install -d -o root -g root -m755 "$stage/qt/bin" "$stage/qt/lib/mypass" "$stage/share"
stage_file(){
  local mode=$1 from=$2 to=$3
  if [[ -f "$to" ]] && cmp -s "$from" "$to";then
    sudo -n chown root:root -- "$to";sudo -n chmod "$mode" -- "$to"
  else sudo -n install -o root -g root -m"$mode" "$from" "$to";fi
}
stage_file 755 "$built/bin/mypass" "$stage/qt/bin/mypass"
stage_file 755 "$built/bin/mypass-qt-check" "$stage/qt/bin/mypass-qt-check"
for lib in libmypass_core.so libmypass_ui.so;do stage_file 644 "$built/lib/mypass/$lib" "$stage/qt/lib/mypass/$lib";done
for file in bitwarden-cli.sha256 bitwarden-fixture-items.json bitwarden-fixture-public.pem;do stage_file 644 "$fixture/synthetic/$file" "$stage/share/$file";done
stage_file 644 "$source_root/desktop/qt/tests/root_resume_denial.py" "$stage/share/root-resume-denial.py"
stage_file 644 "$source_root/browser/native/dev.itsmesamey.mypass.json" "$stage/share/native-host-manifest.json"
# The CLI path must sit under the same exact root-owned private lib directory.
sudo -n install -d -o root -g root -m755 "$stage/qt/lib/mypass/bitwarden"
stage_file 755 "$fixture/synthetic/bw" "$stage/qt/lib/mypass/bitwarden/bw"
for file in bin/mypass bin/mypass-qt-check lib/mypass/libmypass_ui.so lib/mypass/libmypass_core.so;do cmp -s "$built/$file" "$stage/qt/$file";done
# Browser gets only its immutable installed system files and a private profile.
namespace_fixture="/fixture/$(basename "$fixture")"
printf 'root:x:0:0:root:/root:/bin/sh\nfixture:x:1000:1000:fixture:%s/home:/bin/sh\n' "$namespace_fixture" >"$fixture/etc/passwd"
printf 'root:x:0:\nfixture:x:1000:\n' >"$fixture/etc/group"
printf 'passwd: files\ngroup: files\nhosts: files dns\n' >"$fixture/etc/nsswitch.conf"
printf '127.0.0.1 localhost\n' >"$fixture/etc/hosts"
printf '00000000000000000000000000000042\n' >"$fixture/etc/machine-id"
log="$fixture/native-namespace.log"
if [[ -f "$log" ]];then
  previous="$fixture/native-namespace-failure-$(date +%s).log";mv -- "$log" "$previous"
fi
printf 'Private fixture: %s\n' "$fixture"
# Bubblewrap defaults auto-created parents to 0700 under the root wrapper.
# Explicit traversable parents are namespace-owned only; private data and
# source bind mounts retain their original owner and permissions.
parents=(); ancestor=$(dirname "$built")
while [[ "$ancestor" != / ]];do parents=("$ancestor" "${parents[@]}");ancestor=$(dirname "$ancestor");done
mount_dirs=();for ancestor in "${parents[@]}";do mount_dirs+=(--perms 0755 --dir "$ancestor");done
# No user home, host /run, session keyring socket, host network, audio or live display.
sudo -n bwrap --die-with-parent --new-session --unshare-pid --unshare-ipc --unshare-net --unshare-uts \
  --cap-drop ALL --cap-add CAP_NET_ADMIN --cap-add CAP_SETUID --cap-add CAP_SETGID --cap-add CAP_SETPCAP \
  --ro-bind /usr /usr --perms 0755 --dir /opt --ro-bind /opt/brave-bin /opt/brave-bin \
  --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib /lib64 \
  --proc /proc --dev /dev --perms 0755 --tmpfs /run --perms 1777 --tmpfs /tmp \
  --perms 0755 --dir /etc --perms 0755 --dir /qa --perms 0755 --dir /fixture "${mount_dirs[@]}" \
  --ro-bind /etc/fonts /etc/fonts --ro-bind /etc/ld.so.cache /etc/ld.so.cache \
  --ro-bind "$fixture/etc/passwd" /etc/passwd --ro-bind "$fixture/etc/group" /etc/group \
  --ro-bind "$fixture/etc/nsswitch.conf" /etc/nsswitch.conf --ro-bind "$fixture/etc/hosts" /etc/hosts \
  --ro-bind "$fixture/etc/machine-id" /etc/machine-id \
  --perms 0755 --dir /etc/brave --perms 0755 --dir /etc/brave/native-messaging-hosts \
  --perms 0755 --dir /etc/chromium --perms 0755 --dir /etc/chromium/native-messaging-hosts \
  --perms 0755 --dir /etc/opt --perms 0755 --dir /etc/opt/chrome --perms 0755 --dir /etc/opt/chrome/native-messaging-hosts \
  --ro-bind "$stage/share/native-host-manifest.json" /etc/brave/native-messaging-hosts/dev.itsmesamey.mypass.json \
  --ro-bind "$stage/share/native-host-manifest.json" /etc/chromium/native-messaging-hosts/dev.itsmesamey.mypass.json \
  --ro-bind "$stage/share/native-host-manifest.json" /etc/opt/chrome/native-messaging-hosts/dev.itsmesamey.mypass.json \
  --bind "$fixture" "$namespace_fixture" --ro-bind "$stage/qt" "$built" \
  --ro-bind "$stage/qt/bin/mypass" /usr/bin/mypass \
  --ro-bind "$stage/qt/lib/mypass" /usr/lib/mypass --ro-bind "$stage/share" /usr/share/mypass \
  --ro-bind "$source_root/desktop/qt/tests" /qa/desktop --ro-bind "$source_root/browser" /qa/browser \
  --clearenv --setenv PATH /usr/bin:/bin --setenv LANG C.UTF-8 \
  --setenv HOME "$namespace_fixture/home" --setenv XDG_RUNTIME_DIR "$namespace_fixture/runtime" \
  --setenv XDG_DATA_HOME "$namespace_fixture/data" --setenv XDG_CONFIG_HOME "$namespace_fixture/config" \
  --setenv XDG_CACHE_HOME "$namespace_fixture/cache" --setenv XDG_STATE_HOME "$namespace_fixture/state" \
  --setenv TMPDIR "$namespace_fixture/tmp" --setenv QT_QPA_PLATFORM offscreen \
  --setenv MYPASS_PRIVATE_ROOT_TEST 1 --setenv MYPASS_TEST_PORTABLE_NATIVE 1 \
  --setenv DBUS_SESSION_BUS_ADDRESS "unix:path=$namespace_fixture/no-session" \
  --setenv DBUS_SYSTEM_BUS_ADDRESS "unix:path=$namespace_fixture/no-system" \
  /usr/bin/bash -euc '
  root=$1;check=$2;root_verified=$3;verify_only=$4
  # Only loopback in the new network namespace; never the host network.
  ip link set lo up
  if [[ "$root_verified" == 0 ]];then python3 -I -B /usr/share/mypass/root-resume-denial.py "$root";fi
  exec setpriv --reuid=1000 --regid=1000 --clear-groups --bounding-set=-all --inh-caps=-all --ambient-caps=-all --no-new-privs \
    /usr/bin/keyctl session - /usr/bin/bash /qa/desktop/run_portable_fixture_user.sh "$root" "$check" "$verify_only"
  ' mypass-private-root "$namespace_fixture" "$built/bin/mypass-qt-check" "$root_verified" "$verify_only" >"$log" 2>&1
cat "$log"

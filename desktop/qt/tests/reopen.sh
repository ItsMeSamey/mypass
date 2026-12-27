#!/bin/bash
# Exercise the installed client, helper and system socket using an isolated login ring.
# Requires xdotool, keyutils, Xvfb, dbus and xauth.
set -euo pipefail
if [[ ${1:-} != --isolated ]]; then
  exec keyctl session - dbus-run-session -- bash "$0" --isolated
fi
umask 077
tmp=$(mktemp -d "$HOME/mypass-reopen.XXXXXXXX")
export HOME=$tmp XDG_DATA_HOME=$tmp/data XDG_RUNTIME_DIR=$tmp/run XDG_CONFIG_HOME=$tmp/config XDG_CACHE_HOME=$tmp/cache
mkdir "$tmp"/{data,run,config,cache}
export XAUTHORITY=$tmp/auth DISPLAY=:$((200+RANDOM%10000)) QT_QPA_PLATFORM=xcb
touch "$XAUTHORITY"
xauth add "$DISPLAY" . "$(openssl rand -hex 16)"
Xvfb "$DISPLAY" -nolisten tcp -auth "$XAUTHORITY" -screen 0 960x600x24 -noreset >"$tmp/display.log" 2>&1 &
server=$!
app=
cleanup(){
  if [[ -n "$app" ]];then kill "$app" 2>/dev/null || :;fi
  kill "$server" 2>/dev/null || :
  wait "$server" 2>/dev/null || :
  python3 -c 'import shutil,sys;shutil.rmtree(sys.argv[1])' "$tmp"
}
trap cleanup EXIT
sleep .6
kill -0 "$server"
refs(){
  keyctl list @s | grep -c 'user: mypass-resume:' || :
}
launch(){
  /usr/bin/mypass >"$tmp/app.log" 2>&1 &
  app=$!
  sleep 2
  kill -0 "$app"
  local win
  win=$(xdotool search --onlyvisible --pid "$app"|head -1)
  xdotool windowfocus --sync "$win"
}
stopapp(){
  kill -TERM "$app"
  wait "$app" || :
  app=
}
test "$(refs)" = 0
launch
for n in 1 2; do
  xdotool type --delay 12 syntheticreopenpass
  xdotool key Return
  sleep .3
done
sleep 2
test -f "$tmp/data/mypass/personal/origin"
test "$(refs)" = 1
stopapp
launch
test "$(refs)" = 1
# The shortcut only revokes the reference in an authenticated window.
xdotool key ctrl+l
sleep 1
test "$(refs)" = 0
stopapp
launch
test "$(refs)" = 0
stopapp
echo 'PASS create, process exit, automatic reopen, manual lock, locked reopen'

#!/usr/bin/env bash
# Executes only after the isolated root wrapper has dropped UID/caps.
set -euo pipefail
[[ $# == 3 && $(id -u) == 1000 && ${MYPASS_TEST_PORTABLE_NATIVE:-0} == 1 ]]
root=$1;check=$2;verify_only=$3
[[ $(basename "$root") == mypass-check.* && "$XDG_DATA_HOME" == "$root/data" && "$XDG_RUNTIME_DIR" == "$root/runtime" ]]
test -r /qa/desktop/portable_import_tty.py && test -r /qa/browser/tests/portable-browser-fixture.py
test -x "$check" && test -x /usr/bin/mypass && test -r /usr/lib/mypass/libmypass_core.so && test -r /usr/lib/mypass/libmypass_ui.so
test -O "$XDG_DATA_HOME" && test -O "$XDG_RUNTIME_DIR"
if [[ "$verify_only" != 0 ]];then
  [[ $(sha256sum "$root/data/mypass/personal/vault.mypass"|cut -d' ' -f1) == $(cat "$root/portable-tty-import.receipt") ]]
  if [[ "$verify_only" == 1 ]];then "$check" --portable-verify -platform offscreen;fi
  if [[ "$verify_only" == 3 ]];then
    "$check" --portable-edit-only -platform offscreen
    exit 0
  fi
else
  python3 -I -B /qa/browser/tests/unified-native-host.py /usr/bin/mypass
  # Actual installed path is the exact verified root-owned candidate.
  /usr/bin/mypass registry list | python3 -I -B -c 'import json,sys; assert json.load(sys.stdin)["vaults"]==[]; print("PASS installed fixture registry empty")'
  python3 -I -B /qa/desktop/portable_import_tty.py "$check"
fi
"$check" --portable-serve -platform offscreen >"$root/portable-serve.log" 2>&1 & app=$!
trap 'kill "$app" 2>/dev/null || true; wait "$app" 2>/dev/null || true' EXIT
for _ in {1..100};do test -f "$XDG_RUNTIME_DIR/portable-fixture-ready" && break; sleep .1;done
test -f "$XDG_RUNTIME_DIR/portable-fixture-ready"
python3 -I -B /qa/browser/tests/portable-browser-fixture.py --actual-host
wait "$app";trap - EXIT
cat "$root/portable-serve.log"
[[ $(sha256sum "$root/data/mypass/personal/vault.mypass"|cut -d' ' -f1) == $(cat "$root/portable-tty-import.receipt") ]]
printf 'PASS native disclosure/signing kept exact encrypted vault bytes unchanged\n'

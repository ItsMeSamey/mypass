#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
python3 ci/source-check.py
bash -n ci/verify.sh
cc -std=c11 -Wall -Wextra -pedantic -Werror -fsyntax-only bindings/lifecycle.c bindings/vault.c
echo 'PASS linked-caller source syntax only'
sh bindings/check.sh

#!/bin/sh
#  scripts/verify.sh — full local gate: build + tests + flow + Silver.
#  Silver level 2 is the merge gate; scripts/prove.sh logs each stage
#  and reuses Why3 sessions so an interrupted proof resumes.
#  All alr invocations are non-interactive (-n) so this also runs on
#  fresh machines/CI with no toolchain or indexes installed yet.
set -eu
eval "$(alr -n printenv)"
alr -n build
sh scripts/alr-test.sh
sh scripts/prove.sh
echo "verify: build + tests + flow + silver proof green"

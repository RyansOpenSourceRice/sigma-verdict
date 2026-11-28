#!/bin/sh
#  scripts/prove.sh — resumable, timestamped SPARK proof run.
#
#  Stages: flow (no provers) then Silver (the mode/level configured in
#  proof/spark_core.gpr).  Why3 sessions under proof/obj/gnatprove are
#  reused, so rerunning after an interruption continues where the last
#  run stopped instead of starting over.
#
#  Every run writes two files under proof/logs/ (gitignored):
#    prove-<timestamp>.log   full gnatprove output, timestamped stages
#    prove-<timestamp>.mem   RAM/engine samples every 2 seconds
#
#  Environment:
#    PROVE_STAGES=flow|silver|"flow silver"  stages to run (default all)
#    PROVE_JOBS=1                            parallel jobs (default 1)
#    PROVE_TIMEOUT=30                        per-VC prover timeout, seconds
#    PROVE_MEMLIMIT=2000                     per-prover memory limit, MB
#    PROVE_LEVEL=2                           Silver level
#    PROVE_ULIMIT_KB=6291456                 address-space cap (6 GiB);
#                                            0 disables the cap
#    PROVE_LOG=/path/file.log                explicit main log path
#    PROVE_LOG_DIR=dir                       log directory override
#
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"

if ! eval "$(alr -n printenv 2>/dev/null)"; then
   echo "prove: alr printenv failed (is Alire installed?)" >&2
   exit 1
fi
if ! command -v gnatprove >/dev/null 2>&1; then
   echo "prove: gnatprove not found (run: alr -n toolchain --select)" >&2
   exit 1
fi

log_dir=${PROVE_LOG_DIR:-proof/logs}
mkdir -p "$log_dir"
stamp=$(date +%Y%m%d-%H%M%S)
log=${PROVE_LOG:-$log_dir/prove-$stamp.log}
mem=${PROVE_MEM_LOG:-$log_dir/prove-$stamp.mem}
stages=${PROVE_STAGES:-flow silver}
if [ "$stages" = all ]; then
   stages="flow silver"
fi
jobs=${PROVE_JOBS:-1}
vc_timeout=${PROVE_TIMEOUT:-30}
memlimit=${PROVE_MEMLIMIT:-2000}
level=${PROVE_LEVEL:-2}
ulimit_kb=${PROVE_ULIMIT_KB:-6291456}

: >"$log"
: >"$mem"

monitor_pid=
cleanup() {
   if [ -n "$monitor_pid" ]; then
      kill "$monitor_pid" 2>/dev/null || true
      wait "$monitor_pid" 2>/dev/null || true
   fi
}
trap cleanup EXIT HUP INT TERM

monitor() {
   while :; do
      printf '%s ' "$(date +%H:%M:%S)" >>"$mem"
      free -m 2>/dev/null |
         awk '/^Mem:/{printf "used=%sMB avail=%sMB ", $3, $7}' >>"$mem"
      ps -eo rss,comm --no-headers 2>/dev/null |
         awk '$2 ~ /gnat|why3|alt-ergo|cvc5|z3|colibri/ {
                 s += $1; n++;
                 if ($1 > mx) { mx = $1; mxc = $2 }
              }
              END {
                 printf "engine=%dMB procs=%d max=%dMB(%s)\n",
                        s / 1024, n, mx / 1024, mxc
              }' >>"$mem"
      sleep 2
   done
}

run_stage() {
   name=$1
   shift
   printf '\n=== %s stage=%s ===\n' \
      "$(date +%Y-%m-%dT%H:%M:%S%z)" "$name" | tee -a "$log"
   printf 'command:' | tee -a "$log"
   printf ' %s' "$@" | tee -a "$log"
   printf '\n' | tee -a "$log"

   set +e
   if [ "$ulimit_kb" -gt 0 ] 2>/dev/null; then
      (ulimit -v "$ulimit_kb" 2>/dev/null || true; exec "$@")
   else
      "$@"
   fi >>"$log" 2>&1
   rc=$?
   set -e

   if [ "$rc" -eq 0 ]; then
      printf '=== %s stage=%s OK ===\n' \
         "$(date +%Y-%m-%dT%H:%M:%S%z)" "$name" | tee -a "$log"
   else
      printf '=== %s stage=%s FAILED rc=%d ===\n' \
         "$(date +%Y-%m-%dT%H:%M:%S%z)" "$name" "$rc" | tee -a "$log"
   fi
   return "$rc"
}

printf 'prove: log    %s\n' "$log" | tee -a "$log"
printf 'prove: memory %s\n' "$mem" | tee -a "$log"
printf 'prove: stages %s\n' "$stages" | tee -a "$log"
printf 'prove: jobs=%s timeout=%ss memlimit=%sMB level=%s ulimit=%sKB\n' \
   "$jobs" "$vc_timeout" "$memlimit" "$level" "$ulimit_kb" | tee -a "$log"
gnatprove --version 2>&1 | tee -a "$log"

if command -v free >/dev/null 2>&1; then
   monitor &
   monitor_pid=$!
fi

for stage in $stages; do
   case "$stage" in
      flow)
         if ! run_stage flow gnatprove -P proof/spark_core.gpr \
            --mode=flow -j"$jobs" --report=statistics
         then
            printf 'prove: failed; rerun to resume from cached flow/proof state\n' >&2
            exit 1
         fi
         ;;
      silver)
         if ! run_stage silver gnatprove -P proof/spark_core.gpr \
            --mode=silver --level="$level" --checks-as-errors=on \
            -j"$jobs" --memlimit="$memlimit" --timeout="$vc_timeout" \
            --report=statistics
         then
            printf 'prove: failed; rerun to resume from the Why3 sessions\n' >&2
            exit 1
         fi
         ;;
      *)
         printf 'prove: unknown stage "%s" (flow, silver)\n' "$stage" >&2
         exit 2
         ;;
   esac
done

printf 'prove: complete; log %s\n' "$log"

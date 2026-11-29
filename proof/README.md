# Proof workspace

`spark_core.gpr` analyses `src/` (and the `units/` proof harness) only.
The boundary stays out: it is `SPARK_Mode (Off)` by design.

## Commands

```sh
eval "$(alr -n printenv)"

# Resumable, timestamped flow + Silver run
sh scripts/prove.sh

# One stage only
PROVE_STAGES=flow   sh scripts/prove.sh
PROVE_STAGES=silver sh scripts/prove.sh

# Full project gate (build + tests + flow + Silver)
sh scripts/verify.sh
```

`scripts/prove.sh` writes `proof/logs/prove-<timestamp>.log` and a
matching `.mem` file with RAM/engine samples every 2 seconds.  Both are
gitignored.  Why3 sessions stay under `proof/obj/gnatprove`, so rerunning
after an interruption continues where the last run stopped.  The script
also caps the process address space at 6 GiB (`PROVE_ULIMIT_KB=0`
disables the cap).

## OOM postmortem (2026-11-28)

Silver level 2 used to die with almost no output and could take the
whole VM down.  The artifacts showed the failure was **formula
generation**, not a prover:

- `proof/obj/gnatprove/ada___sigma_verdict__defaults__engine__eval_node.gnat-json`
  grew to ~123 MB.
- `gnat2why` left `Fatal error: out of memory` in a temporary file; the
  driver then mis-reported it as `unexpected character 'F'` in
  `sigma_verdict-defaults.ads`.
- Reproducing under `ulimit -v 6000000` aborted in the same place while
  RSS stayed low: the address space, not resident memory, was the
  limit.

Cause: GNATprove inlines local subprograms by default.  Inlining the
recursive `Eval_Node` graph pulled every `Match_Field` ->
`Text_Matches` -> windash/`expand` body into one Why3 formula.  The
result exceeded 6 GiB before any prover started.  `--memlimit` only
caps prover processes, so it never helped.

Fix: `spark_core.gpr` sets `--no-inlining` for
`sigma_verdict-defaults.ads` and `sigma_verdict-engine.adb` only.
Contract-level proof of the same checks is small and fast; the IP unit
keeps inlining because it is small and relies on slice bounds.

That switch exposed real contract gaps, now closed:

- `Windash_Consume` requires `Start <= H'Length`.
- `Find_Field` and `Find_Placeholder` bound their result by `Count`.
- `Append_Literal` and `Match_Expanded` carry the loop invariants
  needed by their array writes.

Current result (P7, fresh `gnatprove --clean` + `sh scripts/prove.sh`):
1159 checks proved, 0 unproved; peak engine RSS is reported in the
newest `proof/logs/*.mem` file.

The final pre-pause log and memory samples are archived, compressed, in
`proof/history/` because GitHub Actions logs expire.  See
`proof/history/README.md` for the commit, hashes and counts.

## If a proof run dies again

1. Read the newest `proof/logs/prove-*.log` and check the last stage.
2. Look for `Fatal error: out of memory`, `compilation abandoned`, or
   an unexpectedly large `*.gnat-json` in `proof/obj/gnatprove`.
3. Re-run `sh scripts/prove.sh`; the Why3 sessions resume proved VCs.
4. If a new inlining blow-up appears, add the offending unit to the
   file-specific `--no-inlining` switches in `spark_core.gpr` before
   weakening any proof goal.

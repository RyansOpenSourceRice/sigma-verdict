# Maintenance status

## Paused, not abandoned

`sigma-verdict` is paused after the P7 Sigma 2.1 conformance work
(2026-11-28). The repository is not archived, the code is not abandoned,
and `main` remains the canonical branch. The planned review is around
2027-02-28; this date may move, but it is the intended resume point.

The repository is in a deliberate low-maintenance state: no scheduled
workflows, no open pull requests, no open issues, and no active feature
work. Defect or security reports may be acknowledged slowly while
paused.

## Green baseline

The last full gate on the P7 code (`c59461e`, merged to `main` in
`991d15f`) was:

- `sh scripts/verify.sh`: build + tests + flow + Silver passed.
- Flow: **173 checks**.
- Silver level 2: **1159 checks, 0 unproved**.
- `pre-commit run --all-files`: passed.
- Final proof log and memory sample: `proof/history/2026-11-28-p7-verify.*.gz`.

## Reproducible environment

- `alire/alire.lock` is committed and resolves `adayaml 0.2.0`,
  `aunit 26.0.0`, and `gnatprove 16.1.0`.
- CI pins `gnat_native=16.1.0` and `gprbuild=26.0.1`.
- CI pins its Alire indexes to commit SHAs:
  - community `637ee364230e2a56ae055f97661959d4a6639bc8`
    (`stable-1.4.0`)
  - flyology `dd1fad8bb2f1402cc36fc824fd0ffac198e964e7`
- Actions and external tools are pinned by SHA or version in
  `.github/workflows/ci.yml`.
- Sigma baseline: Sigma 2.1 / pySigma 2.1.0 as of 2026-11-28.
  Re-check the upstream specification before resuming, rather than
  assuming it has not moved.

## Resume checklist

1. Fetch `main` and confirm the worktree is clean:
   `git switch main && git pull --ff-only`.
2. Restore the toolchain and dependencies:
   `eval "$(alr printenv)"`, then `alr build`.
3. Re-run the full gate: `sh scripts/verify.sh`.
4. Confirm the lockfile and index pins still resolve; re-evaluate
   `adayaml 0.3.0` and any newer Sigma 2.x specification delta.
5. Re-read `ROADMAP.md`, `SPECIFICATION.md`, and `CHANGELOG.md` before
   changing public API or grammar behavior; the P7 non-goals still apply
   unless deliberately revised.
6. If a proof failure appears, start with `proof/README.md` and the
   archived P7 evidence before changing proof settings.

## What “paused” does not mean

It does not mean the contract is unmaintained or that the API is stable:
the project is still explicitly pre-0.1.0. P7 is a conformance
checkpoint, not a 1.0 production release; production hardening is future
work under the post-P7 section in `ROADMAP.md`. It does mean the current
tree, lockfile, CI gate, documentation, and proof evidence are being left
intact so the project can be resumed without reconstructing its state.

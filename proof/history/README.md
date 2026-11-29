# Archived proof evidence

`proof/logs/` is gitignored and CI logs/artifacts expire, so the final
pre-pause proof output is archived here in compressed form.

## 2026-11-28 — P7 final gate

- Code commit: `c59461e` (P7); merged to `main` as `991d15f` (PR #11).
- Command: `sh scripts/verify.sh`.
- Flow: 173 checks.
- Silver level 2: 1159 checks, 0 unproved.
- Toolchain reported by the run:
  - FSF GNAT 16.1.0
  - Why3 1.8.2+git
  - Alt-Ergo 2.6.1
  - cvc5 1.3.2
  - Z3 4.15.4
- Original log: 4,280 lines.

Files:

| File | SHA-256 (compressed) |
| --- | --- |
| `2026-11-28-p7-verify.log.gz` | `3961e16e6a42f140ca26e2eb91b84f052b20af24fec23e1c7478f1e8d6a08965` |
| `2026-11-28-p7-verify.mem.gz` | `ae1c6a9f063ab751576f7139611133144c8c28651c794704135ffd5783cd260e` |

Uncompressed hashes:

- log: `d3f0bd27ff3c3e01a0894e8b8601a297bd0ea75f0f4cbf1b71fe01dfc9a3f3e7`
- mem: `ac0d1cac79cc430915d83604fe78cbff4e9cc2a61d92f9094519a2d6dbeac787`

Inspect without writing an uncompressed file:

```sh
gunzip -c proof/history/2026-11-28-p7-verify.log.gz | less
gunzip -c proof/history/2026-11-28-p7-verify.mem.gz | less
```

# sigma-verdict

[![CI](https://img.shields.io/github/actions/workflow/status/RyansOpenSourceRice/sigma-verdict/ci.yml?branch=main&style=flat-square&label=CI)](https://github.com/RyansOpenSourceRice/sigma-verdict/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue?style=flat-square)](LICENSE)
[![SPARK](https://img.shields.io/badge/SPARK-Silver%20%7C%201159%20proved-blueviolet?style=flat-square)](proof/README.md)
[![Version](https://img.shields.io/badge/version-0.1.0--dev-orange?style=flat-square)](CHANGELOG.md)

An independent Sigma rule evaluator written in the Ada programming language — parse, validate, and match Sigma detection rules against logs. Not affiliated with or endorsed by AdaCore or the Sigma project.

> **Status: P7 conformance checkpoint; maintenance pause (not abandoned).**
> P0-P7 implement the current Sigma 2.1 evaluation scope: structural
> modifiers, views (`windash`/`wide`/`utf16le`/`base64*`),
> comparisons/CIDR, `neq`, timestamp parts, wildcards and the spec `re`
> subset, `fieldref`/`expand`, and parenthesized conditions with
> `1 of them`/`all of them`. The P5 state model, P5/P7 correlation
> loader (metric types, aliases and multi-field fields), P6 loader
> validation and P7 multi-document stream loader are in place.
>
> P7 is a conformance milestone, not a 1.0 release. The library remains
> pre-0.1.0 (the public API is not frozen); production hardening,
> packaging and the 1.0 API freeze are deliberately deferred to the
> post-P7 phase rather than silently claimed by this checkpoint. The
> pause is a planned stop at a green, reproducible state. The planned
> review is around 2027-02-28; see [MAINTENANCE.md](MAINTENANCE.md) for
> the pinned baseline and resume checklist. Legacy Sigma v1
> `count()`/`near`, SIEM translation and `value_median` remain explicit
> non-goals.

## Layout

- `src/` — generic SPARK core (`Sigma_Verdict.Engine`); capacities are
  generic formals, `Sigma_Verdict.Limits` holds reviewed defaults.
- `boundary/` — YAML loader (`Sigma_Verdict.Boundary`, SPARK off);
  every lossy input becomes an explicit `Load_Error`, never truncation.
- `proof/` — proof-only GPR (`spark_core.gpr`) that sees `src/` only.
- `tests/` — `smoke` (core), `yaml_smoke` (end-to-end),
  `validation_smoke` (P6 schema), `stream_smoke` (P7 streams) and
  corpus.
- `examples/` — minimal embedding (`detect_whoami`).

## Quick start

```sh
eval "$(alr printenv)"
alr build
sh scripts/alr-test.sh     # build + run smoke tests
sh scripts/prove.sh        # resumable, timestamped flow + Silver proof
sh scripts/verify.sh       # build + tests + flow + Silver
```

See `DESIGN.md` for the shape, `SPECIFICATION.md` for the API log and
`proof/README.md` for the proof workflow and the OOM postmortem.

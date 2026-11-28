# sigma-verdict
An independent Sigma rule evaluator written in the Ada programming language — parse, validate, and match Sigma detection rules against logs. Not affiliated with or endorsed by AdaCore or the Sigma project.

> **Status: in core development, not yet usable in production tools.**
> The core covers P0-P6: structural modifiers, views
> (`windash`/`wide`/`base64*`), comparisons/CIDR, wildcards and the
> spec `re` subset, `fieldref`/`expand`, and parenthesized conditions
> with `1 of them`/`all of them`. Legacy `count()` aggregation parses
> but fails closed until the P5 state model; the P5 event-count,
> value-count and temporal windows, group-key table, correlation-rule
> loader and rule-reference resolver are in place. P6 loader validation
> enforces required metadata, known status/id/license shapes, resolvable
> condition references and illegal-chain rejection at load. `aliases`,
> multi-field `value_count`, `value_sum`/`value_avg`/`value_percentile`
> and `near` stay fail-closed.

## Layout

- `src/` — generic SPARK core (`Sigma_Verdict.Engine`); capacities are
  generic formals, `Sigma_Verdict.Limits` holds reviewed defaults.
- `boundary/` — YAML loader (`Sigma_Verdict.Boundary`, SPARK off);
  every lossy input becomes an explicit `Load_Error`, never truncation.
- `proof/` — proof-only GPR (`spark_core.gpr`) that sees `src/` only.
- `tests/` — `smoke` (core), `yaml_smoke` (end-to-end),
  `validation_smoke` (P6 schema) and corpus.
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

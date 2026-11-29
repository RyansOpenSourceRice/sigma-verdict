# ROADMAP.md — sigma-verdict: run any current Sigma 2.x rule

Goal: `sigma-verdict` evaluates any current Sigma 2.x detection rule —
full detection semantics in the SPARK core, fail-closed on everything
outside the proven subset, silver-clean at every step.

## Status — paused after P7 (2026-11-28)

The P0-P7 conformance scope is complete and the merge gate is green.
P7 is not a 1.0 production-readiness claim; the post-P7 phase is
deliberately deferred. Development is paused, not abandoned: `main` is
canonical, no scheduled jobs are running, and `MAINTENANCE.md` records
the reproducible baseline and resume checklist. The planned review is
around 2027-02-28.

Locked decisions (2026-11-16):
- D1 Correlation state is caller-owned. The library stays stateless and
  reentrant; multi-event rules take an explicit bounded state record
  in/out (norm for SPARK detection-library workflows).
- D2 IPv6 CIDR is in scope (P2). 128-bit parse + prefix match in core,
  malformed input fails closed.
- D3 `near` is outside the Sigma 2.x grammar. It is rejected at load,
  and no placeholder node is reserved: P7 removed the earlier `N_Near`
  node. Reintroducing v1 semantics would be a separate design decision,
  not a latent API shape.
- D4 Conformance corpus is hand-written vectors only. SigmaHQ's rule
  corpus is DRL-licensed and is never vendored; pySigma is a grammar
  reference, not a test source.

## P0 — Close-out + scaffolding (prerequisite for all below)
- Close the open silver findings (type invariants, bound asserts).
- `prove-silver` fully green, not just tracking.
- Exit: silver level 2 `--checks-as-errors=on` clean on `dev`.

## P1a — Structural modifiers (first build)
`cased` (opt-out of ASCII folding), `all` (list conjunction),
`exists` (standalone boolean presence), plus the chain legality gate:
at most one matcher token per chain, illegal combos fail closed as
`Unsupported` (no silent shadowing). No new buffers, no new proof
machinery. `exists` is standalone with a boolean value at load.

## P1b — Value views
`windash` (placeholder-exact per the pySigma reference: only ASCII
`-`/`/` at non-word-boundary positions expand, 5-way, variable stride
in the matcher — canonical folding would over-match, so no
canonicalization), `wide`/`utf16le`/`utf16be` (NUL-interleaved views,
ASCII-only needles, rejected at load otherwise),
`utf16` (BOM variant), `base64` (encoded form only, never the plain
value), `base64offset` (exact 3-phase construction per pySigma: prepend
0/1/2 spaces, encode, cut per offset). As built: derivation lives in
the boundary (auditable, SPARK off); the core matches over derived
bytes plus stride-aware windash matchers. `base64offset` requires a
single value (lists refused with `Load_Unsupported_Chain`);
`wide`-family and `base64`-family never mix in one chain
(`Unsupported`); `utf16le` is canonical (P7 corrected the earlier
rejection; `wide` is its alias).

## P2 — Comparisons + CIDR (v4 + v6)
`gt`/`gte`/`lt`/`lte` on the `E_Int` path; 32-bit and 128-bit prefix
matching; malformed input fails closed. Boundary rejects non-numeric
comparison values with `Load_Bad_Integer`. As built: IP parse/match
lives in the standalone `Sigma_Verdict.IP` seam unit (core
constructors + matching, boundary maps failures to `Load_Bad_Value`);
host bits mask leniently (formal spec silent, documented divergence
from pySigma strictness); `::`-compression, embedded IPv4 and bare-IP
full prefixes supported; v4 sides compare in IPv6 space as
`::ffff:0:0/96`. Detection `neq` was added in P7 (Sigma 2.1).

## P3a — Wildcards + `re` subset (as built)
Unescaped `*`/`?` in a plain value already mean wildcard in Sigma,
so the boundary detects implicit wildcards and routes them to the
pattern path — required for "any rule", not just explicit
modifiers. Glob `*`/`?` compile to NFA; the `re` spec PCRE subset
(literals, `. * + ?`, `{n,m}`, classes, `^$`, alternation,
grouping, `i`/`m`/`s`) runs on a Thompson NFA Pike VM with static
loop bounds (norm: `shacl-ada` `sh:pattern`). No `GNAT.Regpat`
anywhere (backtracking ReDoS, AdaCore Gem #25). Out-of-subset
constructs fail closed as a named `Load_Unsupported_Pattern`
(growing-subset table in SPECIFICATION.md); malformed patterns as
`Load_Bad_Value`. Literal values unescape Sigma backslashes at
load. As built: boundary compiles to variable-length NFA bytecode
(Appel-style in-code patch chains, uniform pending exits, reserved
entry jump, over-budget aborts as `Load_Too_Long`); the core
executes one left-to-right pass with per-access guards.

## P3b — `fieldref` + `expand` (built)
Match-time equality against another event field (`fieldref`;
missing field is a clean non-match) and `%name%` substitution from
a caller-owned placeholder map (`expand`, D1-consistent; unknown
placeholder is `Unsupported`). Both reuse the P3a match path, so
P3b is wiring plus tests, not new proof machinery. As built:
anchor matchers compose with `fieldref` (the target's runtime text
runs through them; int==int otherwise), `expand` lists validate
each item (span-free items match literally), and ref/exp mixes with
patterns, views, comparisons, cidr, or (for `fieldref`) lists are
loader-refused; malformed templates are `Load_Bad_Value`.

## P4 — Condition grammar
As built (P4a): parentheses with optional padding, `NOT` binding a
group, `1 of them` / `all of them` / `1 of *` / `all of *`, and
name-prefix selectors. Unbalanced parentheses and unknown references
fail closed at load.
As built (P4b, later removed in P7): legacy Sigma v1 aggregation
`base | count() [by F {, F}] cmp N` used to parse into `N_Count`.
Sigma 2.1 has no pipe aggregation; P7 removed the node and now
rejects `count()` and `near` at load.

## P5 — Correlations
As built (P5a): `Sigma_Verdict.Correlation` generic with a
caller-owned bounded ring window (monotonic ticks, overwrite-oldest),
`Count_In_Window`, `Holds`/`Matches`; boundary `Parse_Timeframe`
maps `s`/`m`/`h`/`d`/`w` to seconds. Shared `Sigma_Verdict.Time`
and `Sigma_Verdict.Threshold` hold the common types.
As built (P5b): `Sigma_Verdict.Value_Window` stores bounded
`(tick, value)` observations and counts distinct values in the same
half-open window (`Distinct_In_Window`/`Matches`).
As built (P5c): `Sigma_Verdict.Temporal_Window` stores bounded
`(tick, rule)` observations, `All_Seen` implements `temporal` and
`Ordered` implements `temporal_ordered`; the ring is walked in
chronological order for the ordered case.
As built (P5d): `Sigma_Verdict.Group_Keys` is a caller-owned,
append-only bounded key-to-slot table (`Find`/`Find_Or_Create`);
callers keep their windows in the parallel slots.
As built (P5e): `Sigma_Verdict.Correlation_Spec` +
`Boundary.Load_Correlation` parse the four core 2.x correlation types
and all six comparators; `Resolve` maps rule references to a
caller-owned name/id catalog. Stateless `Evaluate` is untouched.
P7 extends this with the three metric types, aliases and multi-field
`condition.field`.

## P6 — Validation hardening + corpus
As built: `Load_Detection` requires non-empty `title`, a non-empty
`logsource` mapping with a `category`/`product`/`service` classifier
(keys limited to `category`/`product`/`service`/`definition`) and
`detection`. Optional `id` is a canonical UUID, `status` is one of
Sigma's five statuses, and `license` is non-empty metadata text.
Duplicate known keys, duplicate selection names, scalar
`logsource`/`detection`, mapping conditions and root-level
`condition` fail as `Load_Bad_Metadata` or
`Load_Duplicate_Selection`; missing required fields fail as
`Load_Missing_Field`. Exact condition references and `name_*` prefix
selectors must resolve at least one selection
(`Load_Unresolved_Condition`). Loader-side `Chain_Supported` gates
illegal modifier mixes as `Load_Unsupported_Chain`, while views
(including `windash`) over integers stay `Load_Bad_Value`. New error
variants carry byte-offset `Detail` where the failing token is known.
Corpus adds hand-written vectors for `startswith`, `endswith`,
`utf16be`, `gte`/`lt`/`lte`, `windash`-on-integer, two-matcher
chains, and every schema rejection (D4).

## P7 — Sigma 2.1 conformance re-baseline
As built: legacy Sigma v1 aggregation (`count()`, `near`) is removed
from the grammar and rejected at load. Detection `neq` evaluates for
scalar, list, numeric, view and `fieldref` chains; `utf16le` is
accepted as the canonical UTF-16LE token (`wide` remains its alias);
and `minute`/`hour`/`day`/`week`/`month`/`year` extract ISO-8601
timestamp components. Correlation support gains metric types
`value_sum`, `value_avg` and `value_percentile`
(`Sigma_Verdict.Metric_Window`), optional `aliases`, multi-field
`condition.field`, and the standard `---` multi-document stream via
`Boundary.Load_Stream` (detection and correlation callbacks, no
whole-stream rule array). `value_percentile` uses nearest-rank with
an optional `percentile` key (default 50).

## Post-P7 — production readiness (not started)

P7 proves Sigma 2.1 conformance, not production readiness. A future 1.0
gate is expected to cover the API freeze, release packaging,
capacity/performance and integration/fuzz testing, and operational
documentation. These are explicitly deferred, not silently assumed
complete by the P7 checkpoint.

## Invariants (every phase)
- SPECIFICATION.md delta + CHANGELOG.md entry on any public API change.
- `verify.sh` (build + tests + flow proof) green.
- Silver level 2 `--checks-as-errors=on` clean before merge.
- Tests-first for each evaluator; fail-closed, no truncation, no
  backtracking matchers.

## Non-goals
SIEM query backends (this crate evaluates; it does not translate to
SIEM queries), legacy Sigma v1 `near`/aggregation semantics,
`value_median` (not in the 2.1 specification/schema), and graduating
`Sigma_Verdict.IP` to a standalone Alire crate (explicit future,
shaped for by the seam).

# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

## [Unreleased]
### Added
- P7 Sigma 2.1 conformance: detection `neq`, canonical `utf16le`,
  `minute`/`hour`/`day`/`week`/`month`/`year` timestamp parts, metric
  correlations (`value_sum`, `value_avg`, `value_percentile`) with
  `Sigma_Verdict.Metric_Window`, correlation `aliases` and multi-field
  `condition.field`, and `Boundary.Load_Stream` for standard
  `---`-separated multi-document streams (callback API, no
  whole-stream rule array). `Correlation_Spec.Field_For`/`Has_Field`
  expose alias and field lookup. New `Load_Error` variant
  `Load_Too_Many_Documents`.
- P6 validation hardening: `Load_Detection` now requires non-empty
  `title`, a non-empty `logsource` mapping with a
  `category`/`product`/`service` classifier (only
  `category`/`product`/`service`/`definition` keys), and `detection`.
  Optional `id` (canonical UUID), `status` (Sigma status enum) and
  `license` (non-empty text) are shape-checked. Duplicate known keys,
  duplicate selection names, scalar `logsource`/`detection`, mapping
  conditions, root-level `condition`, unresolved exact/`name_*`
  condition references, and illegal modifier chains are rejected at
  load. New `Load_Error` variants: `Load_Unresolved_Condition`,
  `Load_Duplicate_Selection`, `Load_Bad_Metadata`,
  `Load_Missing_Field`, with byte-offset `Detail` where known. Corpus
  adds vectors for `startswith`, `endswith`, `utf16be`, `gte`/`lt`/
  `lte`, `windash` over integers, two-matcher chains, and the new
  schema failures; `validation_smoke` covers duplicate keys inline
  (duplicate YAML keys are not valid corpus fixtures for `check-yaml`).
### Changed
- Project development paused after P7 (not abandoned). Added
  `MAINTENANCE.md`, committed `alire/alire.lock`, pinned the Alire
  indexes to commit SHAs, and archived the final P7 proof log under
  `proof/history/`.
- Clarified that P7 is a Sigma 2.1 conformance checkpoint, not a 1.0
  production-readiness claim; production hardening is a distinct future
  phase.
### Removed
- Legacy Sigma v1 `count()` aggregation and `near` condition nodes.
  Sigma 2.1 has no pipe aggregation; both are now rejected at load
  instead of parsing into an always-unsupported `N_Count`.
### Fixed
- `utf16le` is accepted as a canonical modifier (the 2.1 appendix
  names it directly; `wide` is an alias) rather than rejected.
### Added
- P5 state-model slice: shared `Sigma_Verdict.Time` and
  `Sigma_Verdict.Threshold`, `Sigma_Verdict.Correlation`
  (caller-owned event-count window), `Sigma_Verdict.Value_Window`
  (distinct values in the same window), `Sigma_Verdict.Temporal_Window`
  (`temporal`/`temporal_ordered` over `(tick, rule)` observations),
  `Sigma_Verdict.Group_Keys` (bounded key-to-slot table),
  `Sigma_Verdict.Correlation_Spec` (parsed correlation spec and
  rule-reference resolver) and `Sigma_Verdict.Boundary.Parse_Timeframe`
  (`30s`, `5m`, `1h`, `1d`, `2w` to seconds). `Load_Correlation`
  parses `event_count`, `value_count`, `temporal` and
  `temporal_ordered` with all six comparators; `aliases`, multi-field
  `value_count` and `value_sum`/`value_avg`/`value_percentile` are
  refused. Adds `Load_Unsupported_Correlation`,
  `Load_Bad_Correlation`, `Load_Empty_Correlation` and
  `Load_Too_Many_Rules`.
- Condition grammar (P4a): parentheses (including adjacent to
  identifiers), `1 of them` / `all of them`, and `1 of *` / `all of *`.
  `not` now binds a parenthesized group; name-prefix selectors keep
  working.
- Legacy Sigma v1 aggregation (P4b): `base | count() [by F {, F}] cmp N`
  now loads into `N_Count` with the base condition, up to four group
  fields, comparator and threshold. `Evaluate` stays fail-closed
  (`Error_Unsupported_Condition`) until the P5 state model.
  `count(field)` and `near` remain loader-rejected.
- `fieldref` and `expand` (P3b), end to end: `fieldref` compares
  two event fields at match time (text through the anchor
  matchers, int==int only without them; missing targets and type
  mixes are clean non-matches), `expand` substitutes `%name%`
  templates from a caller-owned placeholder map (unknown names
  fail closed at match time; multi-valued names OR, capped at
  Max_Values_Per_Sel combinations). New public surface:
  `Placeholder_Map`/`Empty_Placeholders`/`Add_Placeholder`,
  `Max_Placeholders`/`Max_Placeholder_Values`, `Mod_Fieldref`/
  `Mod_Expand`; loader refuses ref/exp mixes with patterns,
  views, comparisons, cidr, and lists (`fieldref`) or integer
  lists (`expand`) as `Load_Unsupported_Chain`, and malformed
  templates as `Load_Bad_Value`.
- Wildcards and regex (P3a), end to end: implicit unescaped `*`/`?`
  route plain values to the pattern path (bare glob full-matches,
  `contains`/`startswith`/`endswith` tighten anchoring); `re`
  implements the spec PCRE subset (literals, `.` `^$` `*` `+` `?`
  `{n,m}`, classes with ranges and negation, alternation, grouping,
  `i`/`m`/`s` subflags) on a single-pass Pike VM over boundary-
  compiled NFA bytecode. New public surface: `NFA_Program`
  (bytecode + anchor/fold flags), `E_Pattern_List`, `Has_Re_Modifier`,
  `Has_Pattern_Modifier`, `Max_Pattern_Code` capacity,
  `Load_Unsupported_Pattern` (names the offending offset; the SPEC
  growing-subset table tracks what is still refused). Malformed
  patterns are `Load_Bad_Value`; `re`/globs over integers are
  `Load_Bad_Value`; literal values now unescape Sigma backslashes
  at load (`a\*b` denotes `a*b`).
- Numeric comparisons (`gt`/`gte`/`lt`/`lte`) on the integer path,
  end to end: bare plain integers only, else `Load_Bad_Integer`;
  lists OR by default and AND with `all`. New public surface:
  `E_CIDR`/`E_CIDR_List`, `IP_Network` matching, `Comparison_Of`.
- CIDR prefix matching (v4 + full v6) via the new standalone
  `Sigma_Verdict.IP` seam unit (see DESIGN.md "Library seams"):
  strict dotted quads, single-`::` compression, embedded IPv4,
  bare-IP full prefixes; host bits mask leniently (documented
  divergence from pySigma strictness), everything ambiguous fails
  closed. New loader errors: none (malformed networks reuse
  `Load_Bad_Value`, mixed operators reuse `Load_Unsupported_Chain`).
- Value-view modifiers end to end: `windash` (placeholder-exact
  5-way class, stride-aware matchers), `wide`/`utf16`/`utf16be`
  (NUL-interleaved views, BOM for `utf16`), `base64` (encoded-only)
  and `base64offset` (exact 3-phase alternatives, OR-linked even
  under `all`). New public surface: `View_Text`/`To_View_Text`,
  `Mod_UTF16`, view legality in `Chain_Supported`, `Field_Views`,
  `Load_Unsupported_Chain` (base64offset over lists), `Max_View_Length`
  capacity. Canonical pySigma 2.1.0 tokens only: `utf16le` now loads
  as `Load_Unknown_Modifier`; views over integers are `Load_Bad_Value`.
### Fixed
- Silver level 2 now proves end to end. Inlining the recursive
  `Eval_Node` graph built a >6 GiB Why3 formula and OOM-killed
  `gnat2why` before any prover ran; the engine instance is now
  analysed with `--no-inlining` (see `proof/spark_core.gpr` and
  DESIGN.md "Proof shape"). Closed the contract gaps this exposed:
  `Windash_Consume` needs `Start <= H'Length`, `Find_Field` and
  `Find_Placeholder` bound their result by `Count`, and
  `Append_Literal`/`Match_Expanded` carry the loop invariants their
  array writes need. `Find_Placeholder` gains a public `Post` (see
  SPECIFICATION.md). `scripts/prove.sh` runs flow + Silver with
  timestamped and memory-sample logs and resumes from Why3 sessions;
  `scripts/verify.sh` now includes it.
- YAML list values now accumulate on the owning selection frame
  (scalars arrive while the sequence's skip frame is on top) and
  `Add_List_Item` converts before counting: previously every YAML
  list loaded empty with phantom slots, so list rules could never
  match (found by the new `contains|all` end-to-end test).
- `Field_Name` now carries `Dynamic_Predicate (Length <= Max_Field_Length)`:
  out-of-range names fail fast at construction instead of surfacing as
  unprovable slices (closes silver high + 2 mediums). `Value_Text`,
  `Event_Text` and `Pattern_Text` carry the same bound invariant
  (closes the `Text_Matches`-site slice mediums).
- `Ends_With_At` loop carries an `Offset + K` bound invariant for the
  silver prover (closes 8 mediums).
- `Ends_With_At` elaborates its offset only after the length guards: a
  needle longer than the haystack returns no-match instead of raising
  `Constraint_Error` (found by silver level 2; regression-covered in
  `smoke`).
### Added
- `cased` (case-sensitive matching), `all` (list conjunction) and
  `exists` (standalone boolean presence) modifiers, end to end from
  YAML. Chains with more than one matcher token now fail closed as
  `Unsupported` instead of last-wins; malformed `exists` rules are
  rejected at load with the new `Load_Bad_Value`.
- Generic SPARK Silver core: bounded selections, `contains`/`startswith`/
  `endswith` linear matchers, condition trees with `1 of`/`all of`.
- adayaml boundary loader with explicit `Load_Error` on any lossy input.
- Smoke tests (core + YAML end-to-end) and `tests/corpus/4728_whoami.yml`.
- Proof harness `proof/spark_core.gpr` (flow proved; silver in progress).

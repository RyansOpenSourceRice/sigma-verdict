# SPECIFICATION.md — sigma-verdict (public API delta log)

## 0.1.0-dev (in development, unreleased)
- `Sigma_Verdict.Engine` (generic): `Detection` subset —
  `Selection` (EventID integer equality, `CommandLine`
  `contains`/`startswith`/`endswith` ASCII case-insensitive),
  condition trees (`selection`, `AND`/`OR`/`NOT`, `1 of`/`all of`).
- `Sigma_Verdict.Boundary.Load_Detection`: YAML text to
  `Compiled_Rule`; required `title`/`logsource`/`detection` are
  validated, optional `id`/`status`/`license` are shape-checked, and
  other metadata is accepted and ignored; every lossy case is a
  `Load_Error`.
- Public API stability is NOT promised before 0.1.0.
- Condition grammar: parentheses (with or without padding),
  `1 of them` / `all of them`, `1 of *` / `all of *` and `not` bind as
  documented. Legacy Sigma v1 `count()` aggregation and `near` are
  **not** in the 2.x grammar: both are rejected at load.
- P5 state-model slice: shared `Sigma_Verdict.Time` (`Tick`/`Span`)
  and `Sigma_Verdict.Threshold` (`Kind`/`Holds`),
  `Sigma_Verdict.Correlation` (caller-owned event-count `Window`,
  `Observe`/`Clear`, `Count_In_Window`, `Matches`),
  `Sigma_Verdict.Value_Window` (bounded `(tick, value)` observations,
  `Distinct_In_Window`, `Matches`),
  `Sigma_Verdict.Temporal_Window` (bounded `(tick, rule)` observations,
  `All_Seen` for `temporal`, `Ordered` for `temporal_ordered`),
  `Sigma_Verdict.Group_Keys` (bounded append-only key-to-slot table)
  and `Sigma_Verdict.Boundary.Parse_Timeframe` (`s`/`m`/`h`/`d`/`w` to
  seconds).
- Correlation spec and loader: `Sigma_Verdict.Correlation_Spec` carries
  the parsed kind, rule references, group fields, multi-field
  `condition.field`, timespan, comparator, threshold, optional
  percentile and `aliases`; `Resolve` maps references to a caller-owned
  name/id catalog, and `Field_For`/`Has_Field` expose alias and field
  lookup. `Load_Correlation` accepts the 2.1 types (`event_count`,
  `value_count`, `temporal`, `temporal_ordered`, `value_sum`,
  `value_avg`, `value_percentile`) and all six comparators.
  `Sigma_Verdict.Metric_Window` supplies caller-owned sum, average and
  nearest-rank percentile aggregates. New `Load_Error` variants:
  `Load_Unsupported_Correlation`, `Load_Bad_Correlation`,
  `Load_Empty_Correlation`, `Load_Too_Many_Rules`,
  `Load_Too_Many_Documents`. Stateless `Evaluate` is unchanged.
- P6 validation hardening: `Load_Detection` requires non-empty
  `title`, a non-empty `logsource` mapping with a
  `category`/`product`/`service` classifier (keys limited to
  `category`/`product`/`service`/`definition`) and `detection`;
  `id` must be a canonical UUID, `status` one of
  `stable`/`test`/`experimental`/`deprecated`/`unsupported`, and
  `license` non-empty metadata text. Duplicate known keys, duplicate
  selection names, scalar `logsource`/`detection`, mapping conditions
  and a root-level `condition` are schema errors. Exact condition
  references and `name_*` prefix selectors must resolve to at least
  one selection at load. Loader-side chain legality now uses
  `Chain_Supported`, so several matchers/views/operators are refused
  as `Load_Unsupported_Chain`; `windash` and other views over integer
  values stay `Load_Bad_Value` (strings only). New `Load_Error`
  variants: `Load_Unresolved_Condition`, `Load_Duplicate_Selection`,
  `Load_Bad_Metadata`, `Load_Missing_Field`, with byte-offset
  `Detail` wherever the failing token is known.
- P7 conformance: detection `neq` evaluates as a final negation
  (scalar, list, numeric, view and `fieldref` chains); `utf16le` is a
  canonical UTF-16LE token (`wide` is its alias); and
  `minute`/`hour`/`day`/`week`/`month`/`year` extract ISO-8601
  timestamp components before integer comparison. `Load_Stream`
  accepts standard `---`-separated multi-document streams, routing
  correlation documents and detection rules to access-to-procedure
  handlers (no whole-stream rule array); `Detail` remains an absolute
  byte offset.
- `Field_Name` carries `Dynamic_Predicate (Length <= Max_Field_Length)`:
  only constructor-built names are valid; out-of-range `Length` fails
  fast instead of producing unprovable slices.
- `Find_Placeholder` carries
  `Post => Find_Placeholder'Result <= Map.Count` so callers can index
  `Map.Entries` at contract level (no behaviour change; the function
  already returned 0 or a valid entry).

## Subset table (Sigma 2.x target; see ROADMAP.md for phases)

| Surface | Phase 1 (now) | Later |
|---|---|---|
| Matchers: exact, `contains`, `startswith`, `endswith` | evaluate | — |
| Flags: `cased`, `all`, `exists` | evaluate | — |
| Views: `windash`, `wide`/`utf16le`/`utf16be`/`utf16`, `base64`, `base64offset` | evaluate | — |
| Illegal chains (several matchers, mixed views, mixed operators) | `Load_Unsupported_Chain` at load | — |
| Views/windash over integers, `base64offset` over lists | `Load_Bad_Value` / `Load_Unsupported_Chain` | — |
| Schema: required `title`/`logsource`/`detection`, UUID `id`, `status` enum, non-empty `license`, logsource keys | validated at load (`Load_Missing_Field` / `Load_Bad_Metadata`) | — |
| Duplicate selections, unresolved exact/prefix condition references | `Load_Duplicate_Selection` / `Load_Unresolved_Condition` | — |
| `gt`/`gte`/`lt`/`lte`, `cidr` (v4+v6) | evaluate | — |
| `neq` in detection (generic, numeric, `fieldref`) | evaluate (final negation) | — |
| Timestamp parts `minute`/`hour`/`day`/`week`/`month`/`year` | evaluate over ISO-8601 text | — |
| Wildcards: implicit unescaped `*`/`?` (glob; no explicit token in 2.x) | evaluate (NFA; bare full-match, matcher tokens anchor) | — |
| `re` spec PCRE subset: literals, `.` `^$` `*` `+` `?` `{n,m}`, classes `[a-z]` `[^a-z]`, alternation, grouping, `i`/`m`/`s` subflags | evaluate (Thompson NFA, single-pass Pike VM; bare `re` searches) | — |
| `re` PCRE escapes `\n` `\t` `\r` `\\` plus escaped metacharacters | evaluate (literals/controls) | — |
| `re` outside the spec subset (backrefs, lookarounds, shorthand classes, `\b`, lazy/possessive quantifiers, `{n,m}`-on-assertion) | `Load_Unsupported_Pattern` (Detail = offending offset; subset grows, see below) | growing |
| Malformed patterns (dangling `\`, leading quantifier, stacked quantifiers, unclosed class/group, bad range) | `Load_Bad_Value` | — |
| `re`/glob over integers, mixed int/text pattern lists | `Load_Bad_Value` | — |
| `cased` + `re|i`, patterns + views/comparisons/cidr, duplicate pattern sources | `Unsupported` (refused chain) | — |
| Literal backslash escapes in plain values (`\*` `\?` `\\`) | unescaped at load (`a\*b` denotes `a*b`) | — |
| `fieldref` (single target; bare/anchor matchers; int==int; missing target or type mix is a clean non-match) | evaluate | — |
| `fieldref` with pattern sources, views, comparisons, cidr, or lists | `Load_Unsupported_Chain` (refused chain) | — |
| `expand` over literal matchers, scalar or text list (`%name%` from caller map; unknown name is match-time `Unsupported`; a span-free list item is a degenerate template matching itself) | evaluate | — |
| `expand` with pattern sources, views, comparisons, cidr (scalar or list), or over an integer-only list | `Load_Unsupported_Chain` (refused chain) | — |
| Malformed `expand` templates (unterminated `%`, empty/invalid `%name%`) | `Load_Bad_Value` | — |
| `expand` × pattern substitution (runtime text cannot precompile) | `Load_Unsupported_Chain` (refused chain; growth item, see below) | growing |
| Conditions: `AND`/`OR`/`NOT`, `1 of`/`all of` (`name_*`, `them`, `*`), parens | evaluate | — |
| Legacy `count()` aggregation and `near` | `Load_Unknown_Condition` (Sigma v1, removed from 2.x grammar) | — |
| Correlations: `event_count`, `value_count`, `temporal`, `temporal_ordered`, `value_sum`, `value_avg`, `value_percentile` | windows / `Metric_Window` / `Load_Correlation` / `Resolve` / `Field_For` | — |
| Correlation `aliases` and multi-field `condition.field` | parsed and exposed to callers | — |
| Correlation comparators `gt`/`gte`/`lt`/`lte`/`eq`/`neq` | `Load_Correlation` maps to `Threshold.Kind` | — |
| Multi-document YAML (`---`) | `Boundary.Load_Stream` with detection/correlation callbacks | — |

## Growing pattern subset (P3a transparency log)

`Load_Unsupported_Pattern` names the rule's offset where evaluation
stops. Each entry is a commit to build out, not a permanent refusal:

- Shorthand classes (`\d` `\w` `\s` and negations), `\b` word
  boundary, backreferences, lookarounds/lookbehinds, lazy and
  possessive quantifiers, `{n,m}` on `^`/`$` assertions.
- PCRE-lenient fallbacks (documented, fail-closed toward non-match):
  invalid `{n,m}` forms read literally (`a{2,1}` matches `a{2,1}`);
  unmatched `)` reads literally; `$` also matches before a final
  LF (PCRE `$` semantics, with and without `m`).
- `expand` × pattern: substituting runtime placeholder text into a
  pattern needs a match-time compiler, which would drag pattern
  parsing into the proven core. Refused loudly until that path
  exists; literal-matcher `expand` covers the common rules meanwhile.

## Placeholder lexical rules (`expand`)

- A placeholder is `%name%` where `name` is 1..Max_Field_Length
  characters of `[A-Za-z0-9_]`. The map is caller-owned and passed
  per `Evaluate` call (D1: the library stays stateless); a
  well-formed name absent from the map is match-time
  `Error_Unsupported_Modifier`, never a silent miss.
- A `%` that cannot open a valid placeholder (lone `%`, a name
  with other characters, an unterminated span) fails load with
  `Load_Bad_Value`, except a bare `%` with no alphanumeric run
  after it, which stays literal. There is no `%` escape: `\%`
  keeps the backslash and the `%` still opens a span.
- One placeholder maps to 1..Max_Placeholder_Values texts;
  matching ORs over the values. Several multi-valued placeholders
  in one value combine up to Max_Values_Per_Sel alternatives;
  beyond that the match answers `Unsupported` instead of dropping
  combinations silently. An empty value list is a clean non-match.
- An `expand` list follows the generic list rules on top of the
  template check: every item must be template-shaped (span-free
  items are degenerate templates matching themselves), an
  integer-only list is refused (`Load_Unsupported_Chain` — there
  is no text to substitute into), and a mixed int/text list stays
  `Load_Bad_Integer`.

## Changing this file
Any public API change requires a `SPECIFICATION.md` delta entry plus
a `CHANGELOG.md` entry in the same commit.

# DESIGN.md — sigma-verdict

## Problem
Detect Sigma-style selections (`EventID: 4728` plus
`CommandLine|contains: 'whoami'`) deterministically on-host, without
regex backtracking (ReDoS) and without silent data loss (truncation,
defaulted fields, ignored modifiers).

## Shape
```
YAML text --[boundary, SPARK off]--> Compiled_Rule --[core, SPARK Silver]--> Eval_Result
```
- `src/`: generic SPARK core (`Sigma_Verdict.Engine`). Capacities are
  generic formals; `Sigma_Verdict.Limits` holds reviewed defaults.
  `proof/` analyzes this directory only.
- `boundary/`: adayaml event-driver (`Sigma_Verdict.Boundary`,
  `SPARK_Mode (Off)`). Translates YAML into core values; every lossy
  situation becomes an explicit `Load_Error`, never truncated data.
- `tests/`: `smoke` (core) + `yaml_smoke` (end-to-end) + corpus.

## Key decisions
- Bounded strings everywhere; overflow is `Too_Long`/`Too_Many_*`,
  never truncation (norm from `pcapng-ada`, `shacl-ada`).
- `contains`/`startswith`/`endswith`: linear scan, ASCII
  case-insensitive fold. No `GNAT.Regpat` (backtracking ReDoS,
  AdaCore Gem #25).
- Integer comparison uses `Integer`; out-of-range magnitudes never
  wrap — the boundary rejects them with `Load_Bad_Integer`, and
  quoted numbers stay text (pySigma types compare operators as
  numeric-only). Type mismatch at match time is a clean non-match,
  mirroring the P1a equality path; event data is untrusted input,
  while a malformed stored rule fails closed as `Unsupported`.
- CIDR matching is exact prefix math over parsed bytes. Host bits
  mask leniently: the formal Sigma specification is silent on
  host-bits-set networks, and on-host matching treats the stated
  prefix as authoritative, matching the network it denotes; a
  stricter compile-time rejection exists in other tooling, and the
  lenient behavior is documented here so rule authors can rely on
  it. Everything ambiguous fails closed: leading-zero octets
  (octal trap), zone IDs, multiple `::`, bad prefixes. IPv4 sides
  compare in IPv6 space as `::ffff:0:0/96`, so v4 rules/events mix
  with v6 exactly; malformed event IPs are clean non-matches.
- Full `Modifier_Kind` enumeration designed in from day one
  (`https://sigmahq.io/docs/basics/modifiers.html`, pySigma 2.1.0
  taxonomy); Phase 1 evaluates bare/`contains`/`startswith`/`endswith`,
  the structural flags (`cased`, `all`, `exists`, `neq`) and the value
  views (`windash`, `wide`/`utf16le`/`utf16be`/`utf16`, `base64`,
  `base64offset`), plus `minute`/`hour`/`day`/`week`/`month`/`year`
  timestamp parts. Chains with several matchers fail closed (no silent
  shadowing); `exists` loads only standalone with a boolean value
  (`Load_Bad_Value` otherwise). `neq` negates the final item match,
  including the `fieldref` composition. Legacy `near`/`count()`
  aggregation is outside the 2.x grammar and rejected at load.
- Value views are derived in the boundary (auditable, SPARK off);
  the core matches over the derived bytes with the existing linear
  matchers, so the proven TCB stays small. `windash` is the exception:
  it cannot pre-derive (5-way expansion is combinatorial), so the core
  runs stride-aware matcher variants keyed off `Mod_Windash` with
  boundary-computed placeholder positions. Placeholder rule mirrors
  pySigma `\B[-/]\b` with an ASCII `[A-Za-z0-9_]` word class
  (documented divergence for non-ASCII). `utf16` is UTF-16LE with a
  BOM (`FF FE`); `base64offset` is exactly pySigma's 3-phase
  construction and its alternatives stay OR-linked even under `all`.
  `base64offset` requires a single value — lists with it are refused
  at load (`Load_Unsupported_Chain`). `utf16le` is canonical and
  `wide` is its alias; views over integers remain refused.
- `Compiled_Rule` static size is dominated by the view tables
  (~1KB per value slot) and the pattern programs (~2KB per value
  slot); `Empty_Rule` copies are avoided on hot paths
  (in-place `Clear_Rule` assigns counts only — a whole-rule
  aggregate transient overflowed the 8 MB test stack once the
  16-program pattern lists landed) so worst-case-capacity rules
  stay inside a default 8 MB stack. Deployments that shrink
  capacities must keep `Max_View_Length >= 2 * Max_Value_Length + 2`
  or wide derivations fail with `Load_Too_Long`.
- Condition tree (`Compiled_Rule.Nodes`) answers `1 of`/`all of`,
  parentheses and `them`. Legacy `count()` and `near` nodes are gone
  (Sigma 2.1 has no pipe aggregation); the loader rejects them.
- Correlation windows (P5) live in separate generics:
  `Sigma_Verdict.Correlation` keeps monotonic ticks and counts events;
  `Sigma_Verdict.Value_Window` keeps `(tick, value)` pairs and counts
  distinct values; `Sigma_Verdict.Temporal_Window` keeps
  `(tick, rule)` pairs and answers `temporal` (`All_Seen`) and
  `temporal_ordered` (`Ordered`, walking the ring in chronological
  order); `Sigma_Verdict.Metric_Window` keeps numeric observations and
  answers sum/average/nearest-rank percentile; `Sigma_Verdict.Group_Keys`
  maps bounded group keys to caller-owned slots. They share
  `Sigma_Verdict.Time` and `Sigma_Verdict.Threshold`. The boundary
  maps Sigma timeframes (`s`/`m`/`h`/`d`/`w`) to seconds and
  `Load_Correlation` parses all seven 2.1 correlation types into
  `Correlation_Spec.Spec`, including multi-field `condition.field` and
  optional `aliases`; `Resolve` maps rule references to a caller-owned
  name/id catalog and `Field_For` resolves aliases per rule position.
  `Load_Stream` splits standard `---` documents and invokes
  detection/correlation handlers, so callers can process a stream
  without materializing an array of whole rules.
- P6 schema validation stays in the boundary: the loader requires
  non-empty `title`, a logsource mapping with a classifier, and
  `detection`; validates UUID `id`, Sigma `status` values and
  non-empty `license`; rejects duplicate known keys/selections,
  malformed detection shapes and unresolved condition references; and
  applies the core's `Chain_Supported` gate at load so illegal
  modifier mixes never reach `Evaluate`. Errors carry byte offsets
  when the failing token is known. `windash` (and every view) remains
  string-only: an integer value is `Load_Bad_Value`, not a silent
  string coercion.
- Recursion in `Eval_Node` carries fuel (`Max_Condition_Nodes`) so a
  cyclic node graph fails closed instead of overflowing the stack.
- No `use` clauses across package boundaries in spec files; explicit
  qualification keeps SPARK flow analysis cheap.

## Pattern engine (P3a)

Glob (`*`/`?`, implicit or explicit) and the spec PCRE subset
compile in the boundary to Thompson NFA bytecode; the core runs one
left-to-right Pike VM pass per field. Programs are variable-length
bytecode in fixed buffers (not state-record tables: sixteen table
programs per pattern list could not stay stack-resident), with a
reserved entry jump, absolute 2-byte targets, ASCII case folding
baked into literals, and per-program fold/multiline/anchor flags
from the chain. Anchors are orthogonal to the pattern: bare glob
full-matches, bare `re` searches, `contains`/`startswith`/`endswith`
tighten entry/exit for either. Explicit `^`/`$` assert inside the
pattern with PCRE `$`-before-final-LF semantics; `m` makes them
per-line; `s` (and glob stars, always) lets matches cross `\n`.

The VM uses only static `for` loops (closure bound = code length +
1 per position; pushes are visited-capped) so termination needs no
fuel argument; every decode is per-access guarded, so hand-built
garbage programs degrade to removed edges (fail-closed toward
non-match) or a loud `Error_Invalid_Rule`, never a mis-index.
Worst case is ~5 steps per (position, code byte) — bounded, usually
tiny, and documented so deployments can budget it.

## Library seams
`Sigma_Verdict.IP` (IP parsing + prefix matching) is built, not
imported: no Alire crate offers a small, SPARK-provable,
dependency-free IP parser (`enet` is an embedded IPv4 stack,
`adare-net`/sockets are runtime-bound and raising, not total), and
the need is ~200 lines with fail-closed total semantics. The unit
is non-generic and depends on nothing else in the crate, so a
future external library replaces two files (`sigma_verdict-ip.ads`
+ `.adb`) without touching core, boundary, tests or proof.
- Seam rules: Engine stores `IP_Network` values and calls only
  `Parse_Address`/`Contains`; Boundary calls only `Parse_Network`
  and maps zero-length results to `Load_Bad_Value`. No dotted-quad,
  hextet, prefix or masking logic may live outside the seam unit.
- Replacement contract: total functions, malformed input yields a
  zero-length network/address (never raises), `Contains` exact over
  the same 4/16-byte + prefix representation, SPARK Silver-clean so
  the core proof holds. Graduation to a standalone Alire crate is an
  explicit non-goal for now (see ROADMAP).

## Proof shape
`proof/spark_core.gpr` proves the core at Silver level 2.
`sigma_verdict-defaults.ads` and `sigma_verdict-engine.adb` are
analysed with `--no-inlining`: inlining the recursive `Eval_Node`
graph expands `Match_Field` -> `Text_Matches` -> windash/`expand`
into one Why3 formula that passes 6 GiB and OOMs `gnat2why` before
any prover runs. At contract level the same checks prove in well
under a second and peak below 1 GiB. `sigma_verdict-ip.adb` keeps
inlining (it is small and relies on slice bounds). `scripts/prove.sh`
runs flow then Silver with a timestamped log, a memory-sample log,
`-j1`, and Why3 session reuse, so an interrupted run resumes. See
`proof/README.md` for the OOM postmortem and recovery steps.

## Non-goals
SIEM query translation, legacy Sigma v1 `near`/aggregation semantics,
`value_median` (not in the 2.1 specification/schema), non-UTF-8 input
handling beyond adayaml, graduating `Sigma_Verdict.IP` to a standalone
Alire crate (explicit future, shaped for by the seam).

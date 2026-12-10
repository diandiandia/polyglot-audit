# Real-shape holdout corpus v0 (2026-12-10)

This corpus is **independent synthetic-authored** code written against
vulnerability SHAPE CLASSES observed as `confirmed` findings in real audit
runs (pattern-level: attacker-controlled entry -> decision/sink family).
No target identifier, path, symbol, or prose from any audited repository
appears here; all class/method names are invented. Leak-zero discipline
applies (`tools/check_payload_leak_zero.py`).

## Why it exists

`tests/fixtures/holdout/` is generated FROM the knowledge cards themselves
(same snippets the signals were authored against), so it can only measure
pipeline wiring. This directory is the first step toward an independent
holdout: the shapes came from real-world findings, the code was written
fresh against the archetype. It still is NOT a curated third-party holdout
(no independent authorship yet) — treat results as directional, not as
published detection rates.

## Isolation rules (READ BEFORE TOUCHING SIGNALS)

1. **Never tune signals or cards against this corpus.** Results are recorded
   per release at most once; adjusting signals because "the holdout flagged
   it" is fitting on the evaluation set.
2. Corpus files are static; extend only by adding new shape pairs with a
   dated log entry below, never by editing existing files to make signals
   match.
3. Card ids join the knowledge catalog id space (`<lang>-NN`) so the
   evaluator can attribute hits; shapes intentionally span several cards.

## Shape log (per file header)

- `php-01` header consumed directly as authorization/tenant decision
- `php-02` request-controlled value widens the "safe method"/cacheability class
- `php-03` session-controlled entry -> filesystem deletion without containment
- `php-04` library-default config flips response framing semantics
- `php-05` user-influenced key material concatenated into SQL
- `ruby-01` attacker header chooses outbound/redirect target host
- `ruby-02` URL parameter reflected into a response header (CR/LF)
- `ruby-03` secret compared with ordinary equality (timing)
- `ruby-04` unanchored partial regex classifies request safety
- `ruby-05` arbitrary callback parameter reflected into a JS body
- `csharp-01` derived path forwarded into process arguments unescaped
- `csharp-02` raw exception text (with client input) surfaced to callers
- `csharp-03` client-relative path truncating write without containment
- `csharp-04` unvalidated header flips the framing state machine
- `csharp-05` attacker-controlled key indexing a dictionary (unhandled null)

## Evaluation log (evaluate at most once per release; never tune on this)

- **2026-12-10 v0 baseline** (`--no-llm-dry-run`, signal scan only):
  denominator 30 files / 15 attributed cards; TP=1 (php-05), FN=14,
  TN=13, **FP=2** (csharp-03 safe, ruby-01 safe), pending=0.
  Reading: syntactic signal patterns generalize to 1/15 real-world shape
  classes (the SQL-concatenation archetype); the LLM layer carries the
  semantic lift for the rest. The two FPs are recorded as known
  over-breadth signals — **not** to be adjusted from this result.

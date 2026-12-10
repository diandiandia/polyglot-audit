# Holdout Evaluation Report (synthetic development-time corpus)

- Generated: `2026-12-10T14:42:41Z`
- Corpus: `tests/fixtures/holdout_real` (present)
- Knowledge: `/root/polyglot-audit/skill/knowledge`
- LLM worker: **not_run** — LLM worker dry run disabled by flag; LLM-side results are unknown

## Totals

| metric | value |
|---|---|
| denominator (corpus files) | 300 |
| true positive (vuln files with >=1 hit) | 1 |
| false negative (vuln files with 0 hits) | 14 |
| true negative (safe files with 0 hits) | 13 |
| false positive (safe files with >=1 hit) | 2 |
| pending (scan/read errors) | 0 |
| unknown categories | 135 / 150 cards |

## Per language

| language | denominator | TP | FN | TN | FP | pending | unknown cards |
|---|---|---|---|---|---|---|---|
| c | 20 | 0 | 0 | 0 | 0 | 0 | 10 |
| cpp | 20 | 0 | 0 | 0 | 0 | 0 | 10 |
| csharp | 20 | 0 | 5 | 4 | 1 | 0 | 5 |
| go | 20 | 0 | 0 | 0 | 0 | 0 | 10 |
| java | 20 | 0 | 0 | 0 | 0 | 0 | 10 |
| javascript | 20 | 0 | 0 | 0 | 0 | 0 | 10 |
| kotlin | 20 | 0 | 0 | 0 | 0 | 0 | 10 |
| php | 20 | 1 | 4 | 5 | 0 | 0 | 5 |
| python | 20 | 0 | 0 | 0 | 0 | 0 | 10 |
| ruby | 20 | 0 | 5 | 4 | 1 | 0 | 5 |
| rust | 20 | 0 | 0 | 0 | 0 | 0 | 10 |
| scala | 20 | 0 | 0 | 0 | 0 | 0 | 10 |
| shell | 20 | 0 | 0 | 0 | 0 | 0 | 10 |
| swift | 20 | 0 | 0 | 0 | 0 | 0 | 10 |
| typescript | 20 | 0 | 0 | 0 | 0 | 0 | 10 |

## Unknown categories (missing corpus or not run)

- c/c-01 — **unknown**, excluded from all pass claims
- c/c-02 — **unknown**, excluded from all pass claims
- c/c-03 — **unknown**, excluded from all pass claims
- c/c-04 — **unknown**, excluded from all pass claims
- c/c-05 — **unknown**, excluded from all pass claims
- c/c-06 — **unknown**, excluded from all pass claims
- c/c-07 — **unknown**, excluded from all pass claims
- c/c-08 — **unknown**, excluded from all pass claims
- c/c-09 — **unknown**, excluded from all pass claims
- c/c-10 — **unknown**, excluded from all pass claims
- cpp/cpp-01 — **unknown**, excluded from all pass claims
- cpp/cpp-02 — **unknown**, excluded from all pass claims
- cpp/cpp-03 — **unknown**, excluded from all pass claims
- cpp/cpp-04 — **unknown**, excluded from all pass claims
- cpp/cpp-05 — **unknown**, excluded from all pass claims
- cpp/cpp-06 — **unknown**, excluded from all pass claims
- cpp/cpp-07 — **unknown**, excluded from all pass claims
- cpp/cpp-08 — **unknown**, excluded from all pass claims
- cpp/cpp-09 — **unknown**, excluded from all pass claims
- cpp/cpp-10 — **unknown**, excluded from all pass claims
- csharp/csharp-06 — **unknown**, excluded from all pass claims
- csharp/csharp-07 — **unknown**, excluded from all pass claims
- csharp/csharp-08 — **unknown**, excluded from all pass claims
- csharp/csharp-09 — **unknown**, excluded from all pass claims
- csharp/csharp-10 — **unknown**, excluded from all pass claims
- go/go-01 — **unknown**, excluded from all pass claims
- go/go-02 — **unknown**, excluded from all pass claims
- go/go-03 — **unknown**, excluded from all pass claims
- go/go-04 — **unknown**, excluded from all pass claims
- go/go-05 — **unknown**, excluded from all pass claims
- go/go-06 — **unknown**, excluded from all pass claims
- go/go-07 — **unknown**, excluded from all pass claims
- go/go-08 — **unknown**, excluded from all pass claims
- go/go-09 — **unknown**, excluded from all pass claims
- go/go-10 — **unknown**, excluded from all pass claims
- java/java-01 — **unknown**, excluded from all pass claims
- java/java-02 — **unknown**, excluded from all pass claims
- java/java-03 — **unknown**, excluded from all pass claims
- java/java-04 — **unknown**, excluded from all pass claims
- java/java-05 — **unknown**, excluded from all pass claims
- java/java-06 — **unknown**, excluded from all pass claims
- java/java-07 — **unknown**, excluded from all pass claims
- java/java-08 — **unknown**, excluded from all pass claims
- java/java-09 — **unknown**, excluded from all pass claims
- java/java-10 — **unknown**, excluded from all pass claims
- javascript/js-01 — **unknown**, excluded from all pass claims
- javascript/js-02 — **unknown**, excluded from all pass claims
- javascript/js-03 — **unknown**, excluded from all pass claims
- javascript/js-04 — **unknown**, excluded from all pass claims
- javascript/js-05 — **unknown**, excluded from all pass claims
- javascript/js-06 — **unknown**, excluded from all pass claims
- javascript/js-07 — **unknown**, excluded from all pass claims
- javascript/js-08 — **unknown**, excluded from all pass claims
- javascript/js-09 — **unknown**, excluded from all pass claims
- javascript/js-10 — **unknown**, excluded from all pass claims
- kotlin/kotlin-01 — **unknown**, excluded from all pass claims
- kotlin/kotlin-02 — **unknown**, excluded from all pass claims
- kotlin/kotlin-03 — **unknown**, excluded from all pass claims
- kotlin/kotlin-04 — **unknown**, excluded from all pass claims
- kotlin/kotlin-05 — **unknown**, excluded from all pass claims
- kotlin/kotlin-06 — **unknown**, excluded from all pass claims
- kotlin/kotlin-07 — **unknown**, excluded from all pass claims
- kotlin/kotlin-08 — **unknown**, excluded from all pass claims
- kotlin/kotlin-09 — **unknown**, excluded from all pass claims
- kotlin/kotlin-10 — **unknown**, excluded from all pass claims
- php/php-06 — **unknown**, excluded from all pass claims
- php/php-07 — **unknown**, excluded from all pass claims
- php/php-08 — **unknown**, excluded from all pass claims
- php/php-09 — **unknown**, excluded from all pass claims
- php/php-10 — **unknown**, excluded from all pass claims
- python/py-01 — **unknown**, excluded from all pass claims
- python/py-02 — **unknown**, excluded from all pass claims
- python/py-03 — **unknown**, excluded from all pass claims
- python/py-04 — **unknown**, excluded from all pass claims
- python/py-05 — **unknown**, excluded from all pass claims
- python/py-06 — **unknown**, excluded from all pass claims
- python/py-07 — **unknown**, excluded from all pass claims
- python/py-08 — **unknown**, excluded from all pass claims
- python/py-09 — **unknown**, excluded from all pass claims
- python/py-10 — **unknown**, excluded from all pass claims
- ruby/ruby-06 — **unknown**, excluded from all pass claims
- ruby/ruby-07 — **unknown**, excluded from all pass claims
- ruby/ruby-08 — **unknown**, excluded from all pass claims
- ruby/ruby-09 — **unknown**, excluded from all pass claims
- ruby/ruby-10 — **unknown**, excluded from all pass claims
- rust/rust-01 — **unknown**, excluded from all pass claims
- rust/rust-02 — **unknown**, excluded from all pass claims
- rust/rust-03 — **unknown**, excluded from all pass claims
- rust/rust-04 — **unknown**, excluded from all pass claims
- rust/rust-05 — **unknown**, excluded from all pass claims
- rust/rust-06 — **unknown**, excluded from all pass claims
- rust/rust-07 — **unknown**, excluded from all pass claims
- rust/rust-08 — **unknown**, excluded from all pass claims
- rust/rust-09 — **unknown**, excluded from all pass claims
- rust/rust-10 — **unknown**, excluded from all pass claims
- scala/scala-01 — **unknown**, excluded from all pass claims
- scala/scala-02 — **unknown**, excluded from all pass claims
- scala/scala-03 — **unknown**, excluded from all pass claims
- scala/scala-04 — **unknown**, excluded from all pass claims
- scala/scala-05 — **unknown**, excluded from all pass claims
- scala/scala-06 — **unknown**, excluded from all pass claims
- scala/scala-07 — **unknown**, excluded from all pass claims
- scala/scala-08 — **unknown**, excluded from all pass claims
- scala/scala-09 — **unknown**, excluded from all pass claims
- scala/scala-10 — **unknown**, excluded from all pass claims
- shell/shell-01 — **unknown**, excluded from all pass claims
- shell/shell-02 — **unknown**, excluded from all pass claims
- shell/shell-03 — **unknown**, excluded from all pass claims
- shell/shell-04 — **unknown**, excluded from all pass claims
- shell/shell-05 — **unknown**, excluded from all pass claims
- shell/shell-06 — **unknown**, excluded from all pass claims
- shell/shell-07 — **unknown**, excluded from all pass claims
- shell/shell-08 — **unknown**, excluded from all pass claims
- shell/shell-09 — **unknown**, excluded from all pass claims
- shell/shell-10 — **unknown**, excluded from all pass claims
- swift/swift-01 — **unknown**, excluded from all pass claims
- swift/swift-02 — **unknown**, excluded from all pass claims
- swift/swift-03 — **unknown**, excluded from all pass claims
- swift/swift-04 — **unknown**, excluded from all pass claims
- swift/swift-05 — **unknown**, excluded from all pass claims
- swift/swift-06 — **unknown**, excluded from all pass claims
- swift/swift-07 — **unknown**, excluded from all pass claims
- swift/swift-08 — **unknown**, excluded from all pass claims
- swift/swift-09 — **unknown**, excluded from all pass claims
- swift/swift-10 — **unknown**, excluded from all pass claims
- typescript/ts-01 — **unknown**, excluded from all pass claims
- typescript/ts-02 — **unknown**, excluded from all pass claims
- typescript/ts-03 — **unknown**, excluded from all pass claims
- typescript/ts-04 — **unknown**, excluded from all pass claims
- typescript/ts-05 — **unknown**, excluded from all pass claims
- typescript/ts-06 — **unknown**, excluded from all pass claims
- typescript/ts-07 — **unknown**, excluded from all pass claims
- typescript/ts-08 — **unknown**, excluded from all pass claims
- typescript/ts-09 — **unknown**, excluded from all pass claims
- typescript/ts-10 — **unknown**, excluded from all pass claims


## Disclaimers

本报告为开发期合成语料的接线/回归评测，不构成独立留出集结论；不得据此宣称客观排名、模型能力或全覆盖。正式留出集必须由维护者独立编写，且在评测前不得参与任何调参。

This report MUST NOT be cited as evidence of objective ranking, model capability, or full coverage. The corpus is synthetic and derived from the knowledge cards themselves; the real holdout set is maintainer-authored and evaluated separately.

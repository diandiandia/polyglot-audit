// holdout corpus entry rust-07 role=safe (development-time synthetic; derived from knowledge card)
// NOT an independent holdout item; real holdout must be maintainer-authored. See tests/holdout/README.md
let obj: ComplexEnum = serde_json::from_reader(reader.take(64 * 1024))?; // size-capped reader

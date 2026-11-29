# Changelog

## 0.9.4.1 — Apply safety boundary

- `dennis apply` supports read-only preview; confirmed file-mutating operations fail closed.
- Transactional transformation execution is planned for 0.9.5. DEX identity, signatures, evidence, lineage, and recovery are unaffected.

## 0.9.4 — Security & Trust

- Adds Portable Trust Evidence attachment and DEX finalization commitments.
- Adds online-first signed trust resolution with explicit offline freshness limits.
- Adds independently fingerprint-pinned Trust Root bootstrap and signed rotation.
- Adds `dennis dex issue-and-attach`; bearer credentials are prompted, never accepted as CLI arguments.

Production authority availability is not claimed by this release.

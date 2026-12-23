# Changelog

## 0.9.4.3 — BDEX and signed lineage

- Introduces extension-based DEX and BDEX packaging profiles.
- DEX preserves authenticated external binary references.
- BDEX embeds selected binary files and nested artifacts.
- Adds stable Region identifiers and Region reconciliation.
- Separates working and official workspace heads.
- Adds signed ancestry verification and institutional certification.
- Extends artifact comparison and workspace observation to external
  binary references.
- Requires complete validation and valid signatures for publication.
- Retains the existing file-mutating apply safety boundary.
- Preserves recovery of supported historical DEX artifacts.

### Limitations

- BDEX server ingestion and XDEX integration are deferred.
- Production institutional authority issuance is not included.
- Atomic recovery currently requires Linux.
- Existing archive size limits remain in effect.
- Certification does not independently establish trusted issuance
  time or current revocation status.


## 0.9.4.1 — Apply safety boundary

- `dennis apply` supports read-only preview; confirmed file-mutating operations fail closed.
- Transactional transformation execution is planned for 0.9.5. DEX identity, signatures, evidence, lineage, and recovery are unaffected.

## 0.9.4 — Security & Trust

- Adds Portable Trust Evidence attachment and DEX finalization commitments.
- Adds online-first signed trust resolution with explicit offline freshness limits.
- Adds independently fingerprint-pinned Trust Root bootstrap and signed rotation.
- Adds `dennis dex issue-and-attach`; bearer credentials are prompted, never accepted as CLI arguments.

Production authority availability is not claimed by this release.

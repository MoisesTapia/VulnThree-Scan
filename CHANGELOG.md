# Changelog

## 1.0.0 — Unreleased

### Scope

- Python/PyPI vulnerability scanning from exact package versions, pinned
  requirements and supported CycloneDX or SPDX SBOM inventories.
- Project-scoped web workspaces, members, API keys and CLI scan imports.
- Source coverage is displayed separately; partial or unverified scans must not
  be interpreted as clean. NVD candidates and public Snyk results are not
  fully verified.
- Historical comparison selects the nearest earlier scan in the same project
  with matching package and source scope. Incomplete coverage or missing
  finding identities makes one-sided differences indeterminate.
- Project owners can transfer or permanently delete projects. Global
  administrators can remove accounts while retaining their historical records.
- The project is licensed under Apache License 2.0; earlier releases retain
  their original license.

### Security and operations

- Browser sessions use revocable JWTs and expire after 15 minutes; production
  cookies use `Secure` and the `__Host-` prefix.
- Web dependency inspection reads PyPI metadata without running package builds.
  CLI dependency resolution requires `--allow-unsafe-build`; it may execute
  package code and must run only with trusted packages in isolation.
- AI providers require explicit selection in Settings and external analysis
  must be enabled separately.

### Release blockers and limitations

- This is a local release candidate, not a published release. CI workflows,
  release provenance, real TLS/proxy configuration and full Docker security
  review must be verified before publication.
- Historical scan comparison matches package names and sources, not branch,
  environment or advisory aliases; absence does not prove a fix.
- SBOM schemas, signatures and completeness are not fully verified, and
  components outside PyPI are not analyzed.
- Python 3.8–3.15 have focused CLI/core matrix coverage, not full-suite
  certification; the portal is tested separately on Python 3.11.
- The CSP still permits `unsafe-inline` and `unsafe-eval`. ASVS assessment is
  partial and is not a certification.
- Dependency consistency was checked locally, but no complete advisory or
  image vulnerability database scan has been completed for this candidate.
  The wheel build emits a setuptools warning about deprecated license metadata.

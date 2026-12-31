# Changelog

## 1.1.0 — 2026-12-31

### Features

- Scan PHP Composer lockfiles in the CLI, web portal, and API using OSV
  Packagist, alongside existing Python support. Preserve production and
  development scopes and support mixed Python and Composer SBOMs.
- Show dependency trees with supplied versions and relationships from Composer
  lockfiles and supported CycloneDX and SPDX inventories.
- Add project descriptions and criticality, severity and CVSS filters, and
  vulnerability context in scan details.
- Show when a finding was previously observed in comparable project scans.
  Track individual findings and schedule source-specific checks per project.
- Expand the Composer API documentation and improve the upload interface.

### Fixes

- Extract identifiable Snyk public-page findings across vulnerability rows,
  deduplicate them, and preserve severity labels without treating unverified
  public HTML coverage as complete.
- Correct report severity handling for unknown values and preserve zero CVSS
  scores in generated reports.
- Require an explicitly configured PostgreSQL password in Docker Compose.
- Restore a visible AI analysis control with an unavailable state when
  external analysis is disabled.

## 1.0.0 — 2026-12-30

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

### Limitations at release

- At release, real TLS/proxy configuration and a full Docker security review
  had not been verified.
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

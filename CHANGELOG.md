# Changelog

## 2.0.0 — Hardened
- All hardcoded values (SonarQube host/IP, tool paths, email, web root) moved to
  `dfosConfig.groovy` defaults, overridable per project; invalid config fails fast.
- Scan target is checked against an `authorizedTargets` allow-list (SSRF guard).
- Reports no longer written to a web root by default: archived as build artifacts
  and published via HTML Publisher. Web-root copy is opt-in (`report.publishToWebRoot`).
- TLS verification ON by default; `security.allowInsecureTls` for self-signed QA only.
- `set -euo pipefail` on infra steps; scanner findings stay non-fatal (gate decides).
- ZAP login secrets kept out of the build log (`set +x`).
- SonarQube now optional (`sonar.enabled`) and skipped cleanly via a `when` guard.
- Added unit tests (JenkinsPipelineUnit) and a pytest for the report generator.
- Added `Dockerfile.agent` for containerised, reproducible scanner tooling.

## 1.0.0
- Initial shared-library extraction from the monolithic Jenkinsfile.

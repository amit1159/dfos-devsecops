# DFOS DevSecOps — Jenkins Shared Library (v2, hardened)

Reusable DevSecOps pipeline — Gitleaks, Semgrep, SonarQube, OWASP ZAP (authenticated
DAST), Trivy, Syft, SBOM scan + gate, consolidated HTML dashboard — packaged as a
Jenkins Shared Library. A project's `Jenkinsfile` is a single `dfosDevSecOps(...)` call.

## What "hardened" means here

| Area | Before | Now |
|---|---|---|
| Config | IPs, paths, email hardcoded in shell | All in `dfosConfig.groovy`, overridable per project, **validated (fail-fast)** |
| Scan target | fixed `case` check | **`authorizedTargets` allow-list** (SSRF guard) |
| Reports | written to `/var/www/html` web root | **archived as build artifacts + HTML Publisher**; web root is opt-in |
| TLS | `curl -k` always | verification **ON**; `security.allowInsecureTls` to opt out |
| Errors | `set +e` everywhere | `set -euo pipefail` on infra; findings stay non-fatal (gate decides) |
| Secrets | risked leaking in logs | `set +x` around ZAP login |
| SonarQube | always on | optional (`sonar.enabled`) |
| Tests | none | JenkinsPipelineUnit spec + pytest |
| Tooling | hand-installed on agent | `Dockerfile.agent` for reproducible tools |

## Layout

```
vars/
  dfosDevSecOps.groovy     ENTRY POINT — resolves config, orchestrates
  dfosConfig.groovy        defaults + deep-merge + validation (single source of truth)
  prepareAndValidate.groovy
  gitleaksScan / semgrepScan / sonarqubeScan / zapScan / trivyScan / syftScan
  sbomVulnScan / sbomGate
  publishReports.groovy    archive + HTML Publisher + optional web root + optional email
resources/com/dfos/devsecops/
  login_parser.py          ZAP login form parser (pure Python)
  generate_reports.py      HTML dashboard generator (pure Python)
test/
  groovy/DfosConfigSpec.groovy    unit tests (JenkinsPipelineUnit)
  python/test_report_generator.py pytest
build.gradle               ./gradlew test
Dockerfile.agent           containerised scanner tooling
Jenkinsfile.sample  VERSION  CHANGELOG.md
```

**Python lives in `resources/`** and is loaded verbatim with `libraryResource` — no
Groovy escape processing, so the old `sh '''...'''` quoting/`\n`/heredoc problems
cannot recur. Edit the `.py` files as normal Python.

## One-time Jenkins setup

1. Push this folder's **contents** to a Git repo (root must show `vars/` + `resources/`).
2. **Manage Jenkins → System → Global [Trusted] Pipeline Libraries → Add**
   - Name `dfos-devsecops`, Default version `main`, Retrieval = Git + credentials.
3. Credentials: `dfos` (git), `sonar` (token), `ZAP_DEVN_USER`, `ZAP_DEVN_PASS`.
4. Global tool: SonarScanner named `sonarscanner` (only if `sonar.enabled`).
5. Plugins: Pipeline, Credentials Binding, Email Extension, **HTML Publisher**.
6. Tooling: either install scanners on the agent, or build `Dockerfile.agent` and run
   the pipeline on that image (then set `tools.trivyBin` / `tools.syftBin` to match).

## Use it

```groovy
@Library('dfos-devsecops') _

dfosDevSecOps(
    git:               [url: 'https://github.com/nrvdesignxdfos/qa-server.git', branch: 'main', credId: 'dfos'],
    sbomName:          'dfos-qa-server',
    qaBaseUrl:         'https://qa.dfos.co/app',
    authorizedTargets: ['https://qa.dfos.co/app'],
    sonar:             [enabled: true, hostUrl: 'http://103.25.175.146',
                        dashboardUrl: 'http://103.25.175.146/dashboard?id=Dfos'],
    email:             [to: 'amit.kumar@designx.in']
)
```

Every other value has a safe default (see `dfosConfig.groovy`). Pin a release with
`@Library('dfos-devsecops@v2.0') _`.

## Test the library

- Groovy unit tests: `./gradlew test`
- Report generator: `pytest test/python/`
- In Jenkins: run the smoke job first (a `libraryResource(...)` echo) before a full build.

## Full-build verification (recommended order)

1. Smoke job loads the library and both resource files.
2. First real build with `report.publishToWebRoot=false` (default) — confirm the
   **DFOS Security Dashboard** link and archived artifacts on the build page.
3. Only then, if you still want the on-server copy, set `publishToWebRoot: true`.

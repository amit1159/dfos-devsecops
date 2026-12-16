// Prepare report dir, validate target against allow-list + tools, write ZAP plan.
def call() {
    sh '''
        set -euo pipefail

        rm -rf "$REPORT_DIR"
        mkdir -p "$REPORT_DIR"
        test -w "$REPORT_DIR"

        echo "Build: $BUILD_NUMBER" > "$REPORT_DIR/build-info.txt"
        echo "Commit: $(git rev-parse HEAD)" >> "$REPORT_DIR/build-info.txt"
        echo "QA URL: $QA_BASE_URL" >> "$REPORT_DIR/build-info.txt"

        # Target allow-list check (SSRF guard) - QA_BASE_URL must be in AUTHORIZED_TARGETS
        ALLOWED=0
        for t in $AUTHORIZED_TARGETS; do
            [ "$t" = "$QA_BASE_URL" ] && ALLOWED=1
        done
        if [ "$ALLOWED" -ne 1 ]; then
            echo "Unauthorized QA target '$QA_BASE_URL'. Allowed: $AUTHORIZED_TARGETS"
            exit 1
        fi

        # Verify required tools
        command -v gitleaks >/dev/null
        command -v semgrep  >/dev/null
        command -v python3  >/dev/null
        command -v ss       >/dev/null
        command -v "$TRIVY_BIN" >/dev/null
        command -v "$SYFT_BIN"  >/dev/null
        test -x "$ZAP_HOME/zap.sh"
        [ -z "${SCANNER_HOME:-}" ] || test -x "$SCANNER_HOME/bin/sonar-scanner"

        # ZAP port must be free
        if ss -lnt | grep -q ":${ZAP_PORT} "; then
            echo "ZAP port ${ZAP_PORT} already in use."
            exit 1
        fi
        echo "All required tools verified. ZAP port ${ZAP_PORT} available."

        # Generate ZAP Automation Framework plan
        cat > "$REPORT_DIR/zap-plan.yaml" <<EOF
env:
  contexts:
    - name: DFOS-QA
      urls:
        - "$QA_BASE_URL"
      includePaths:
        - "${QA_BASE_URL}.*"

jobs:
  - type: spider
    parameters:
      context: DFOS-QA
      maxDuration: 30
      maxDepth: 10

  - type: spiderAjax
    parameters:
      context: DFOS-QA
      browserId: firefox-headless
      maxDuration: 30
      inScopeOnly: true

  - type: passiveScan-wait
    parameters:
      maxDuration: 10

  - type: activeScan
    parameters:
      context: DFOS-QA
      policy: "Pen Test"
      maxRuleDurationInMins: 10
      maxScanDurationInMins: 60

  - type: report
    parameters:
      template: traditional-json
      reportDir: "$REPORT_DIR"
      reportFile: zap-dast-report.json
      reportTitle: DFOS QA DAST Report
      reportDescription: DFOS QA Deep Security Scan

  - type: report
    parameters:
      template: traditional-html
      reportDir: "$REPORT_DIR"
      reportFile: zap-dast-report.html
      reportTitle: DFOS QA DAST Report
      reportDescription: DFOS QA Deep Security Scan
EOF
        echo "ZAP plan generated in $REPORT_DIR."
    '''
}

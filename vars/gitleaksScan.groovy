// Gitleaks secret scanning (findings do not fail the stage; the gate decides).
def call() {
    sh '''
        set -uo pipefail
        gitleaks detect \
            --source . --no-git \
            --report-format json \
            --report-path "$REPORT_DIR/gitleaks-report.json" \
            --redact --exit-code 0
        test -f "$REPORT_DIR/gitleaks-report.json" || { echo "Gitleaks report missing."; exit 2; }
        echo "Gitleaks scan complete."
    '''
}

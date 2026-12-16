// Semgrep SAST (findings non-fatal; writes semgrep.json + semgrep.txt).
def call() {
    sh '''
        set -uo pipefail
        semgrep scan \\
            --config p/php --config p/phpcs-security-audit --config p/security-audit \\
            --config p/owasp-top-ten --config p/cwe-top-25 --config p/xss \\
            --config p/command-injection --config p/sql-injection --config p/secrets \\
            --config p/jwt --config p/insecure-transport --config p/javascript \\
            --exclude vendor --exclude node_modules --exclude tests --exclude assets \\
            --exclude system --exclude reports --exclude 'application/third_party' \\
            --exclude 'application/libraries/dompdf*' --exclude 'semgrep.*' \\
            --timeout 120 --timeout-threshold 0 --max-target-bytes 5000000 \\
            --json-output="$REPORT_DIR/semgrep.json" \\
            --text-output="$REPORT_DIR/semgrep.txt" \\
            . || true
        [ -s "$REPORT_DIR/semgrep.json" ] || echo '{"results":[],"errors":[{"message":"Semgrep produced no JSON; check console."}]}' > "$REPORT_DIR/semgrep.json"
        [ -f "$REPORT_DIR/semgrep.txt" ]  || echo "Semgrep text report not generated." > "$REPORT_DIR/semgrep.txt"
        echo "Semgrep scan complete."
    '''
}

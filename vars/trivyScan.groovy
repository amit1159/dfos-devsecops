// Trivy filesystem scan (vuln+misconfig+secret) + CycloneDX SBOM.
def call() {
    sh '''
        set -uo pipefail
        SKIP="--skip-dirs .git --skip-dirs vendor --skip-dirs node_modules --skip-dirs devsecops-reports --skip-dirs reports"

        "$TRIVY_BIN" fs --scanners vuln,misconfig,secret --severity HIGH,CRITICAL $SKIP \
            --timeout 15m --format json --output "$REPORT_DIR/trivy-report.json" . || true

        "$TRIVY_BIN" fs --scanners vuln,misconfig,secret --severity HIGH,CRITICAL $SKIP \
            --timeout 15m --format template --template "@contrib/html.tpl" \
            --output "$REPORT_DIR/trivy-native.html" . 2>/dev/null || true

        "$TRIVY_BIN" fs --format cyclonedx $SKIP --timeout 15m \
            --output "$REPORT_DIR/trivy-sbom.cdx.json" . || true

        echo "Trivy scan and SBOM complete."
    '''
}

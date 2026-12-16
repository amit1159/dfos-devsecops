// Trivy vulnerability scan against both SBOMs (after the parallel block).
def call() {
    sh '''
        set -uo pipefail
        for SRC in trivy syft; do
            SBOM_FILE="$REPORT_DIR/${SRC}-sbom.cdx.json"
            [ -s "$SBOM_FILE" ] || { echo "$SBOM_FILE missing; skipping."; continue; }
            "$TRIVY_BIN" sbom --scanners vuln --format json \
                --output "$REPORT_DIR/${SRC}-sbom-vulnerabilities.json" "$SBOM_FILE" || true
            "$TRIVY_BIN" convert --format table \
                --output "$REPORT_DIR/${SRC}-sbom-vulnerabilities.txt" \
                "$REPORT_DIR/${SRC}-sbom-vulnerabilities.json" || true
        done
        exit 0
    '''
}

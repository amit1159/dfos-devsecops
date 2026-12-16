// SBOM security gate. warn -> UNSTABLE, block -> FAILURE on findings.
def call() {
    def gateResult = (params.SBOM_GATE_MODE == 'block') ? 'FAILURE' : 'UNSTABLE'
    catchError(buildResult: gateResult, stageResult: gateResult) {
        sh '''
            set -uo pipefail
            GATE_SEV="${SBOM_GATE_SEVERITY:-CRITICAL}"
            SBOM_FILE="$REPORT_DIR/trivy-sbom.cdx.json"
            STATUS_FILE="$REPORT_DIR/sbom-gate-status.txt"

            if [ ! -s "$SBOM_FILE" ]; then
                echo "SKIPPED - Trivy SBOM was not generated" > "$STATUS_FILE"
                echo "Gate skipped: $SBOM_FILE missing."; exit 0
            fi

            # Accepted risks: list CVE IDs in .trivyignore at the repo root.
            "$TRIVY_BIN" sbom --scanners vuln --severity "$GATE_SEV" --exit-code 3 \
                --format table --output "$REPORT_DIR/sbom-gate.txt" "$SBOM_FILE"
            RC=$?
            cat "$REPORT_DIR/sbom-gate.txt" 2>/dev/null || true
            case "$RC" in
                0) echo "PASSED - no $GATE_SEV vulnerabilities" > "$STATUS_FILE" ;;
                3) echo "FAILED - $GATE_SEV vulnerabilities found" > "$STATUS_FILE" ;;
                *) echo "ERROR - Trivy exited with code $RC" > "$STATUS_FILE" ;;
            esac
            cat "$STATUS_FILE"
            exit $RC
        '''
    }
}

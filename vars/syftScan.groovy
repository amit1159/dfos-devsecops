// Syft SBOM generation (CycloneDX + table).
def call() {
    sh '''
        set -uo pipefail
        "$SYFT_BIN" dir:. \
            --exclude ./.git --exclude ./vendor --exclude ./node_modules \
            --exclude ./devsecops-reports --exclude ./reports \
            --source-name "$SBOM_NAME" --source-version "$BUILD_NUMBER" \
            -o cyclonedx-json="$REPORT_DIR/syft-sbom.cdx.json" \
            -o table="$REPORT_DIR/syft-packages.txt" || true
        echo "Syft SBOM complete."
    '''
}

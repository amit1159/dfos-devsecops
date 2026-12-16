// Build consolidated HTML reports + dashboard, then publish them the
// enterprise way: archive as build artifacts + HTML Publisher.
// Web-root copy is OPT-IN (cfg.report.publishToWebRoot). Email is optional.
def call(Map cfg = [:]) {
    Map report = (cfg.report ?: [:])
    Map email  = (cfg.email  ?: [:])
    boolean toWebRoot = report.get('publishToWebRoot', false)
    boolean pubHtml   = report.get('publishHtml', true)
    boolean mail      = email.get('enabled', true)
    String  webRoot   = report.get('webRootDir', '')

    // Generate reports into $REPORT_DIR, then stage a copy under the workspace.
    writeFile file: 'generate_reports.py',
              text: libraryResource('com/dfos/devsecops/generate_reports.py')

    sh '''
        set -uo pipefail
        mkdir -p "$REPORT_DIR"
        python3 "$WORKSPACE/generate_reports.py" || echo "Report generation reported a non-zero exit."
        rm -rf "$WORKSPACE/reports"
        mkdir -p "$WORKSPACE/reports"
        cp -a "$REPORT_DIR/." "$WORKSPACE/reports/"
    '''

    // 1. Archive every report as a build artifact (durable, access-controlled).
    archiveArtifacts artifacts: 'reports/**/*', allowEmptyArchive: true

    // 2. Browsable dashboard on the build page (HTML Publisher plugin).
    if (pubHtml) {
        try {
            publishHTML(target: [
                reportName:           'DFOS Security Dashboard',
                reportDir:            'reports',
                reportFiles:          'index.html',
                keepAll:              true,
                alwaysLinkToLastBuild:true,
                allowMissing:         true
            ])
        } catch (err) {
            echo "publishHTML skipped (HTML Publisher plugin not installed?): ${err}"
        }
    }

    // 3. OPT-IN only: copy to a web root (off by default).
    if (toWebRoot && webRoot?.trim()) {
        withEnv(["WEB_ROOT=${webRoot}"]) {
            sh '''
                set -uo pipefail
                DEST="$WEB_ROOT/$BUILD_NUMBER"
                mkdir -p "$DEST"
                cp -a "$REPORT_DIR/." "$DEST/"
                ln -sfn "$DEST" "$WEB_ROOT/latest"
                echo "Published to web root: $DEST/index.html"
            '''
        }
    }

    // 4. Optional email with the zipped reports.
    if (mail && email.to) {
        try {
            sh '''
                set -uo pipefail
                cd "$WORKSPACE/reports"
                rm -f "$WORKSPACE/devsecops-reports-${BUILD_NUMBER}.zip"
                python3 -m zipfile -c "$WORKSPACE/devsecops-reports-${BUILD_NUMBER}.zip" *.html
            '''
            String gate = fileExists('reports/sbom-gate-status.txt') ?
                readFile('reports/sbom-gate-status.txt').trim() : 'NOT RUN'
            emailext(
                to: email.to,
                from: email.get('from', 'donotreply@designx.in'),
                subject: "DFOS DevSecOps Reports - Build #${env.BUILD_NUMBER} - ${currentBuild.currentResult}",
                mimeType: 'text/html',
                attachmentsPattern: "devsecops-reports-${env.BUILD_NUMBER}.zip",
                body: """
                    <p>Hi,</p>
                    <p>The security scan for <b>Build #${env.BUILD_NUMBER}</b> has completed.</p>
                    <ul>
                      <li><b>Build result:</b> ${currentBuild.currentResult}</li>
                      <li><b>SBOM security gate:</b> ${gate}</li>
                    </ul>
                    <p>Reports are attached and also on the build page under
                    <b>DFOS Security Dashboard</b> / archived artifacts.</p>
                    <p><a href="${env.BUILD_URL}">Open this build</a></p>
                    <p>— Jenkins</p>
                """
            )
        } catch (err) {
            echo "Report email failed: ${err}"
        }
    }
}

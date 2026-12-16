// =====================================================================
// DFOS DevSecOps pipeline — hardened entry point.
//
//   @Library('dfos-devsecops') _
//   dfosDevSecOps(
//       git:               [url: '...', branch: 'main', credId: 'dfos'],
//       sbomName:          'dfos-qa-server',
//       qaBaseUrl:         'https://qa.dfos.co/app',
//       authorizedTargets: ['https://qa.dfos.co/app'],
//       sonar:             [hostUrl: 'https://sonar.internal', dashboardUrl: '...'],
//       email:             [to: 'secops@designx.in']
//   )
//
// Everything else has a safe default in dfosConfig.groovy — override only
// what you need. Nothing is hardcoded in the scanner steps.
// =====================================================================
def call(Map overrides = [:]) {

    // Resolve + validate configuration ONCE, fail fast on bad input.
    Map cfg = dfosConfig(overrides)

    pipeline {
        agent any

        parameters {
            string(name: 'QA_BASE_URL', defaultValue: cfg.qaBaseUrl,
                   description: 'Scan target (must be in authorizedTargets)')
            choice(name: 'SBOM_GATE_SEVERITY', choices: ['CRITICAL', 'HIGH,CRITICAL'],
                   description: 'Severities that trip the SBOM gate')
            choice(name: 'SBOM_GATE_MODE', choices: ['warn', 'block'],
                   description: 'warn = UNSTABLE, block = FAILURE when the gate trips')
        }

        environment {
            // Static, config-driven env (no hardcoded values).
            ZAP_HOME            = "${cfg.tools.zapHome}"
            ZAP_PORT            = "${cfg.tools.zapPort}"
            TRIVY_BIN           = "${cfg.tools.trivyBin}"
            SYFT_BIN            = "${cfg.tools.syftBin}"
            SBOM_NAME           = "${cfg.sbomName}"
            SONAR_HOST_URL      = "${cfg.sonar.hostUrl}"
            SONAR_PROJECT_KEY   = "${cfg.sonar.projectKey}"
            SONAR_PROJECT_NAME  = "${cfg.sonar.projectName}"
            SONAR_DASHBOARD_URL = "${cfg.sonar.dashboardUrl}"
            CURL_INSECURE       = "${cfg.security.allowInsecureTls ? '-k' : ''}"
            AUTHORIZED_TARGETS  = "${cfg.authorizedTargets.join(' ')}"
        }

        options {
            timestamps()
            disableConcurrentBuilds()
            skipDefaultCheckout(true)
            timeout(time: 90, unit: 'MINUTES')
        }

        stages {
            stage('Init & Checkout') {
                steps {
                    script {
                        // Dynamic env that needs the workspace / conditional tools.
                        String base = (cfg.report.baseDir?.trim()) ? cfg.report.baseDir
                                                                    : "${env.WORKSPACE}/devsecops-reports"
                        env.REPORT_DIR = "${base}/${env.BUILD_NUMBER}"
                        if (cfg.sonar.enabled) {
                            env.SCANNER_HOME = tool(cfg.sonar.scannerTool)
                        }
                    }
                    deleteDir()
                    git branch: cfg.git.branch, credentialsId: cfg.git.credId, url: cfg.git.url
                    sh """
                        set -euo pipefail
                        SRC='${cfg.git.composerLock}'
                        DEST="\$WORKSPACE/composer.lock"
                        test -r "\$SRC" || { echo "\$SRC not readable by \$(whoami)."; exit 1; }
                        cp -f "\$SRC" "\$DEST"
                        chmod 644 "\$DEST"
                        ls -l "\$DEST"
                    """
                }
            }

            stage('Prepare & Validate') {
                steps { prepareAndValidate() }
            }

            stage('Parallel Security Scanning') {
                parallel {
                    stage('Gitleaks - Secrets')      { steps { gitleaksScan() } }
                    stage('Semgrep - SAST')          { steps { semgrepScan() } }
                    stage('SonarQube - SAST') {
                        when { expression { cfg.sonar.enabled } }
                        steps { sonarqubeScan() }
                    }
                    stage('OWASP ZAP - Web DAST')    { steps { zapScan() } }
                    stage('Trivy - Filesystem Scan') { steps { trivyScan() } }
                    stage('Syft - SBOM Generation')  { steps { syftScan() } }
                }
            }

            stage('SBOM Vulnerability Scan') { steps { sbomVulnScan() } }

            stage('SBOM Security Gate') { steps { script { sbomGate() } } }
        }

        post {
            always {
                script { publishReports(cfg) }
            }
            success  { echo "Scans complete. Reports archived to this build." }
            unstable { echo "SBOM gate found vulnerabilities (warn mode). See sbom-vuln-report.html in artifacts." }
            failure  { echo "One or more stages failed. See the archived reports/index.html." }
        }
    }
}

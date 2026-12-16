// SonarQube SAST. All project/host values come from env (config-driven).
def call() {
    withCredentials([string(credentialsId: 'sonar', variable: 'SONAR_TOKEN')]) {
        sh '''
            set -uo pipefail
            "$SCANNER_HOME/bin/sonar-scanner" \
                -Dsonar.projectKey="$SONAR_PROJECT_KEY" \
                -Dsonar.projectName="$SONAR_PROJECT_NAME" \
                -Dsonar.projectVersion="$BUILD_NUMBER" \
                -Dsonar.sources=. \
                -Dsonar.host.url="$SONAR_HOST_URL" \
                -Dsonar.token="$SONAR_TOKEN" \
                -Dsonar.sourceEncoding=UTF-8 \
                -Dsonar.php.file.suffixes=.php \
                -Dsonar.qualitygate.wait=false \
                -Dsonar.exclusions="**/composer-setup.php,**/vendor/**,**/system/**,**/application/third_party/**,**/application/libraries/**,**/build/**,**/*_backup_*.php,**/*_old.php,**/node_modules/**,**/.git/**,**/sample_csv/**,**/assets/**,**/devsecops-reports/**" \
                > "$REPORT_DIR/sonarqube-report.txt" 2>&1 || true
            cat "$REPORT_DIR/sonarqube-report.txt"
            echo "SonarQube analysis complete."
        '''
    }
}

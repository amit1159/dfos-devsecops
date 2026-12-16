// Authenticated OWASP ZAP DAST. CSRF-safe login via resources/login_parser.py.
// Requires ZAP_DEVN_USER + ZAP_DEVN_PASS secret-text creds.
// TLS verification is ON unless security.allowInsecureTls=true (CURL_INSECURE).
def call() {
    writeFile file: 'login_parser.py',
              text: libraryResource('com/dfos/devsecops/login_parser.py')

    withCredentials([
        string(credentialsId: 'ZAP_DEVN_USER', variable: 'ZAP_DEVN_USER'),
        string(credentialsId: 'ZAP_DEVN_PASS', variable: 'ZAP_DEVN_PASS')
    ]) {
        sh '''
            set -eu
            set +x   # keep cookies / session token out of the Jenkins log

            # FIX: Jenkins drops env vars with empty values, so default to "" (TLS verify stays ON)
            CURL_INSECURE="${CURL_INSECURE:-}"

            LOGIN_PARSER="$WORKSPACE/login_parser.py"
            AUTH_DIR="$(mktemp -d)"; trap 'rm -rf "$AUTH_DIR"' EXIT

            # Step 1: GET login page (CSRF cookie + token in ONE request)
            curl $CURL_INSECURE -s -c "$AUTH_DIR/jar.txt" "$QA_BASE_URL/login" -o "$AUTH_DIR/login.html"

            # Step 2: Build POST data from the SAME page (CSRF-safe)
            POST_DATA=$(python3 "$LOGIN_PARSER" "$AUTH_DIR/login.html" "$ZAP_DEVN_USER" "$ZAP_DEVN_PASS")

            # Step 3: POST login immediately (same jar = matching CSRF cookie)
            LOGIN_CODE=$(curl $CURL_INSECURE -s -b "$AUTH_DIR/jar.txt" -c "$AUTH_DIR/jar.txt" \
                -o "$AUTH_DIR/login_response.html" -w "%{http_code}" \
                -X POST "$QA_BASE_URL/admin/loginAction" --data "$POST_DATA")
            echo "Login POST status: $LOGIN_CODE (303/302 = success, 403 = CSRF/blocked)"

            # Step 4: Extract cookies for ZAP (HttpOnly-safe)
            COOKIE=$(awk '($0 !~ /^#($| )/ && NF >= 7){printf "%s=%s; ", $6, $7}' "$AUTH_DIR/jar.txt" | sed 's/; $//')
            [ -n "$COOKIE" ] || { echo "Authentication cookie missing. Scan aborted."; exit 1; }

            # Step 5: Verify authenticated dashboard
            CODE=$(curl $CURL_INSECURE -s -o "$AUTH_DIR/dashboard.html" -w "%{http_code}" \
                -b "$COOKIE" "$QA_BASE_URL/admin/dashboard")
            if [ "$CODE" != "200" ]; then
                echo "Dashboard verification failed: HTTP $CODE (login POST was $LOGIN_CODE)"; exit 1
            fi
            if grep -qiE 'type=.?.?password|/app/login"' "$AUTH_DIR/dashboard.html"; then
                echo "Dashboard still shows a login form - auth failed."; exit 1
            fi
            echo "Dashboard verification passed (login $LOGIN_CODE, dashboard $CODE)."

            # Step 6: Run authenticated ZAP deep scan
            "$ZAP_HOME/zap.sh" -cmd -port "$ZAP_PORT" \
                -config "replacer.full_list(0).description=auth" \
                -config "replacer.full_list(0).enabled=true" \
                -config "replacer.full_list(0).matchtype=REQ_HEADER" \
                -config "replacer.full_list(0).matchstr=Cookie" \
                -config "replacer.full_list(0).regex=false" \
                -config "replacer.full_list(0).replacement=$COOKIE" \
                -autorun "$REPORT_DIR/zap-plan.yaml" \
                > "$REPORT_DIR/zap-console-report.txt" 2>&1 || true

            cat "$REPORT_DIR/zap-console-report.txt"
            test -s "$REPORT_DIR/zap-dast-report.html"
            test -s "$REPORT_DIR/zap-dast-report.json"
            echo "ZAP HTML and JSON reports generated successfully."
        '''
    }
}

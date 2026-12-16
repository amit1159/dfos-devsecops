// =====================================================================
// Central configuration resolver + validator.
// Single source of truth for every tunable value. Nothing hardcoded in
// the scanner steps. Precedence (low -> high):
//     built-in defaults  <  per-call overrides (Jenkinsfile map)
// Call: def cfg = dfosConfig(overridesMap)  -> returns a merged Map,
// throws on invalid/missing required values.
// =====================================================================

// Built-in defaults. Edit here (or override per project in the Jenkinsfile).
Map defaults() {
    return [
        git: [
            url:          '',                       // REQUIRED - project repo
            branch:       'main',
            credId:       'dfos',
            composerLock: '/opt/dfos/composer.lock'
        ],
        sbomName:  'dfos-app',
        qaBaseUrl: '',                              // REQUIRED for DAST
        // Only these exact URLs are allowed as a scan target (SSRF guard).
        authorizedTargets: [],                      // REQUIRED - e.g. ['https://qa.dfos.co/app']

        tools: [
            zapHome:  '/opt/zaproxy',
            zapPort:  '8091',
            trivyBin: '/usr/bin/trivy',
            syftBin:  '/usr/bin/syft'
        ],

        sonar: [
            enabled:      true,
            scannerTool:  'sonarscanner',           // Jenkins global tool name
            hostUrl:      '',                        // REQUIRED when sonar.enabled
            projectKey:   'Dfos',
            projectName:  'DF-OS',
            dashboardUrl: '',                        // shown in the HTML report; optional
            credId:       'sonar'
        ],

        report: [
            // Where reports are built. Default: inside the workspace (NOT a web root).
            baseDir:          '',                     // '' => <workspace>/devsecops-reports
            publishHtml:      true,                   // Jenkins HTML Publisher plugin
            publishToWebRoot: false,                  // opt-in only
            webRootDir:       '/var/www/html/devsecops-reports'
        ],

        email: [
            enabled: true,
            to:      '',                              // REQUIRED when email.enabled
            from:    'donotreply@designx.in'
        ],

        security: [
            allowInsecureTls: false                   // true => curl -k (self-signed QA only)
        ]
    ]
}

// Recursive merge: values in 'over' win; nested maps merged, not replaced.
Map deepMerge(Map base, Map over) {
    Map out = [:]
    base.each { k, v -> out[k] = (v instanceof Map) ? new LinkedHashMap(v) : v }
    (over ?: [:]).each { k, v ->
        if (v instanceof Map && out[k] instanceof Map) {
            out[k] = deepMerge(out[k], v)
        } else if (v != null) {
            out[k] = v
        }
    }
    return out
}

void require(Object value, String name, List errors) {
    boolean empty = (value == null) ||
                    (value instanceof String && value.trim() == '') ||
                    (value instanceof List && value.isEmpty())
    if (empty) { errors << name }
}

Map call(Map overrides = [:]) {
    Map cfg = deepMerge(defaults(), overrides)

    List errors = []
    require(cfg.git.url,          'git.url',          errors)
    require(cfg.qaBaseUrl,        'qaBaseUrl',        errors)
    require(cfg.authorizedTargets,'authorizedTargets',errors)
    require(cfg.email.to ?: (!cfg.email.enabled ? 'x' : ''), 'email.to (email.enabled=true)', errors)
    if (cfg.sonar.enabled) {
        require(cfg.sonar.hostUrl, 'sonar.hostUrl (sonar.enabled=true)', errors)
    }
    // The scan target must be in the allow-list.
    if (cfg.qaBaseUrl && cfg.authorizedTargets && !cfg.authorizedTargets.contains(cfg.qaBaseUrl)) {
        errors << "qaBaseUrl '${cfg.qaBaseUrl}' is not in authorizedTargets ${cfg.authorizedTargets}"
    }

    if (errors) {
        error("dfosConfig: invalid configuration -> " + errors.join('; '))
    }
    return cfg
}

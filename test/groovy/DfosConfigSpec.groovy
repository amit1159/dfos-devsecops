import com.lesfurets.jenkins.unit.BasePipelineTest
import org.junit.Before
import org.junit.Test
import static org.junit.Assert.*

/**
 * Unit tests for the config resolver using JenkinsPipelineUnit.
 * Run with: ./gradlew test   (see build.gradle)
 *
 * These verify the library's contract WITHOUT a running Jenkins:
 *  - required fields are enforced
 *  - the scan target must be in the allow-list
 *  - defaults are applied and overrides win
 */
class DfosConfigSpec extends BasePipelineTest {

    def dfosConfig

    @Before
    void setUp() {
        super.setUp()
        // Fail-fast error() mock mirrors Jenkins' error step.
        helper.registerAllowedMethod('error', [String]) { msg -> throw new RuntimeException(msg) }
        dfosConfig = loadScript('vars/dfosConfig.groovy')
    }

    private Map valid(Map extra = [:]) {
        Map base = [
            git:               [url: 'https://git/repo.git'],
            qaBaseUrl:         'https://qa.dfos.co/app',
            authorizedTargets:['https://qa.dfos.co/app'],
            sonar:             [hostUrl: 'https://sonar.internal'],
            email:             [to: 'secops@designx.in']
        ]
        base.putAll(extra)
        return base
    }

    @Test
    void appliesDefaultsAndOverrides() {
        def cfg = dfosConfig.call(valid(sbomName: 'custom-app'))
        assertEquals('custom-app', cfg.sbomName)
        assertEquals('8091', cfg.tools.zapPort)      // default
        assertEquals('main', cfg.git.branch)         // default
    }

    @Test(expected = RuntimeException)
    void failsWhenGitUrlMissing() {
        def bad = valid(); bad.git = [:]
        dfosConfig.call(bad)
    }

    @Test(expected = RuntimeException)
    void failsWhenTargetNotInAllowList() {
        dfosConfig.call(valid(qaBaseUrl: 'https://evil.example/app'))
    }

    @Test
    void sonarHostNotRequiredWhenDisabled() {
        def cfg = dfosConfig.call(valid(sonar: [enabled: false, hostUrl: '']))
        assertFalse(cfg.sonar.enabled)
    }
}

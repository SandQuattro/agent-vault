import Foundation
import XCTest
@testable import PvaultMenuBar

final class ValidationRulesTests: XCTestCase {
    func testDecodeValidationRulesJSON() throws {
        let json = """
        {
          "secret_name_max_len": 64,
          "secret_value_min_len": 8,
          "secret_value_max_len": 65536,
          "env_name_max_len": 128,
          "approver_name_max_len": 64,
          "forbidden_env_patterns": ["LD_*", "IFS", "*_PROXY"]
        }
        """
        let rules = try CanonicalValidationRules.decode(from: Data(json.utf8))
        XCTAssertEqual(rules.secretNameMaxLen, 64)
        XCTAssertEqual(rules.secretValueMinLen, 8)
        XCTAssertEqual(rules.secretValueMaxLen, 65_536)
        XCTAssertEqual(rules.envNameMaxLen, 128)
        XCTAssertEqual(rules.approverNameMaxLen, 64)
        XCTAssertEqual(rules.forbiddenEnvPatterns, ["LD_*", "IFS", "*_PROXY"])
    }

    func testForbiddenEnvGlobMatchingAndAllowlist() {
        let rules = CanonicalValidationRules.fallback
        for blocked in [
            "LD_PRELOAD",
            "dyld_insert_libraries",
            "IFS",
            "ifs",
            "BASH_FUNC_ls%%",
            "PROMPT_COMMAND",
            "XDG_CONFIG_HOME",
            "https_proxy",
            "GH_TOKEN",
        ] {
            XCTAssertTrue(rules.isForbiddenEnvName(blocked), "\(blocked) should be forbidden")
        }
        // Preset allowlist exempts exact (case-insensitive) names.
        XCTAssertFalse(rules.isForbiddenEnvName("GH_TOKEN", allowlist: ["GH_TOKEN"]))
        XCTAssertFalse(rules.isForbiddenEnvName("gh_token", allowlist: ["GH_TOKEN"]))
        XCTAssertFalse(rules.isForbiddenEnvName("OPENAI_API_KEY"))
        XCTAssertNotNil(PolicyFormChecks.envNameError("PROMPT_COMMAND", rules: rules))
        XCTAssertNil(PolicyFormChecks.envNameError("GH_TOKEN", rules: rules, allowlist: ["GH_TOKEN"]))
    }

    func testSuggestSecretNameNormalizesCommonMistakes() {
        XCTAssertEqual(PolicyFormChecks.suggestSecretName("GitHub Token"), "github-token")
        XCTAssertEqual(PolicyFormChecks.suggestSecretName("OPENAI_API_KEY"), "openai_api_key")
        XCTAssertEqual(PolicyFormChecks.suggestSecretName("  prod/stripe.key  "), "prod-stripe.key")
        XCTAssertEqual(PolicyFormChecks.suggestSecretName("---my-key"), "my-key")
        XCTAssertNil(PolicyFormChecks.suggestSecretName("already-valid"))
        XCTAssertNil(PolicyFormChecks.suggestSecretName("---"))
        XCTAssertNil(PolicyFormChecks.suggestSecretName(""))
    }

    func testSuggestEnvNameNormalizesCommonMistakes() {
        XCTAssertEqual(PolicyFormChecks.suggestEnvName("api-key"), "API_KEY")
        XCTAssertEqual(PolicyFormChecks.suggestEnvName("my github token"), "MY_GITHUB_TOKEN")
        XCTAssertEqual(PolicyFormChecks.suggestEnvName("  stripe_key  "), "STRIPE_KEY")
        XCTAssertNil(PolicyFormChecks.suggestEnvName("ALREADY_VALID"))
        XCTAssertNil(PolicyFormChecks.suggestEnvName("123bad"))
        XCTAssertNil(PolicyFormChecks.suggestEnvName(""))
    }
}

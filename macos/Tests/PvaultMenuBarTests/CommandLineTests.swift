import XCTest
@testable import PvaultMenuBar

final class CommandLineTests: XCTestCase {
    private func view(argv: [String]) -> ApprovalView {
        ApprovalView(
            id: "K7Q2M9XD",
            tool: "gh",
            exec: "/usr/bin/gh",
            argv: argv,
            envSecrets: [],
            cwd: "/w",
            workspace: "/w",
            socket: "host",
            peer: PeerView(pid: 7, uid: 1000, exe: nil),
            matchedRule: "approve_prefix: api",
            configDigests: [],
            createdUnix: 0,
            deadlineUnix: 180
        )
    }

    func testCommandLineQuotesTokens() {
        let cases: [([String], String)] = [
            ([], "gh"),
            (["api", "/user"], "gh api /user"),
            (["pr", "merge", "42", "--admin=true"], "gh pr merge 42 --admin=true"),
            (["issue", "create", "--title", "fix bug"], "gh issue create --title 'fix bug'"),
            (["it's"], #"gh 'it'\''s'"#),
            ([""], "gh ''"),
            (["é"], "gh \u{2066}'é'\u{2069}"),
            (["a;rm -rf /", "$HOME"], "gh 'a;rm -rf /' '$HOME'"),
            // A quote followed by a combining mark is still escaped.
            (["a'\u{301}b"], "gh \u{2066}'a'\\''\u{301}b'\u{2069}"),
            // KELVIN SIGN is not the ASCII letter K.
            (["\u{212A}"], "gh \u{2066}'\u{212A}'\u{2069}"),
            // Right-to-left words keep their order.
            (["א", "ב"], "gh \u{2066}'א'\u{2069} \u{2066}'ב'\u{2069}"),
        ]
        for (argv, want) in cases {
            XCTAssertEqual(view(argv: argv).commandLine, want, "\(argv)")
        }
    }
}

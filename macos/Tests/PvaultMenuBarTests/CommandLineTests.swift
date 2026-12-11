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
            (["é"], "gh 'é'"),
            (["a;rm -rf /", "$HOME"], "gh 'a;rm -rf /' '$HOME'"),
        ]
        for (argv, want) in cases {
            XCTAssertEqual(view(argv: argv).commandLine, want, "\(argv)")
        }
    }
}

//! `pentimento-agent-vault` multi-call binary (`pvault`, `pvaultd`, shims).
#![deny(unsafe_code)]

fn main() -> std::process::ExitCode {
    pentimento_agent_vault::run(std::env::args_os().collect())
}

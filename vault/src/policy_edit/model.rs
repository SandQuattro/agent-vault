//! JSON model shared by `pvault policy-client`, `pvault policy-check` and the
//! macOS Rules window.
//!
//! A [`ToolView`] is the read-only projection of one `[tools.<name>]` entry.
//! Only its [`ToolRules`] part is editable and sent back by the Mac. Field
//! order is the serialization order (pinned by the golden NDJSON fixture).

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::policy::eval::{effective_rules, ModeKind};
use crate::policy::presets::{preset, Preset, PresetName};
use crate::policy::schema::{ArgRules, EnvValue, ExecMode, GlobalPolicy, HomeMode, ToolRule};
use crate::{ErrorCode, PvError, PvResult};

/// The fixed (never edited) part of a tool definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FixedJson {
    pub mode: ExecMode,
    pub exec: PathBuf,
    pub sha256: String,
    #[serde(default)]
    pub interpreter: Option<PathBuf>,
    #[serde(default)]
    pub interpreter_sha256: Option<String>,
    #[serde(default)]
    pub preset: Option<PresetName>,
}

/// The editable `[tools.<name>.args]` keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArgRulesJson {
    pub allow_prefixes: Vec<Vec<String>>,
    pub approve_prefixes: Vec<Vec<String>>,
    pub deny_prefixes: Vec<Vec<String>>,
    pub deny_options: Vec<String>,
    pub deny_tokens: Vec<String>,
    pub approve_tokens: Vec<String>,
    pub approve_tokens_ci: Vec<String>,
    /// `None` = unset (defaults `--help`, `--version`); distinct from `[]`.
    #[serde(default)]
    pub sole_options: Option<Vec<String>>,
    pub leading_options: Vec<String>,
    pub path_exempt_prefixes: Vec<Vec<String>>,
    #[serde(default)]
    pub max_extra_positionals: Option<u32>,
    pub deny_shell_meta: bool,
}

/// The editable state of one tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolRules {
    pub approve_all: bool,
    pub allow_git_workspace: bool,
    pub workspaces: Vec<String>,
    pub home: HomeMode,
    pub stdin: bool,
    pub pass_env: Vec<String>,
    /// Values in TOML spelling: `secret:<name>` / `literal:<value>`.
    pub env: BTreeMap<String, String>,
    pub args: ArgRulesJson,
}

/// A compiled-in preset, as shown read-only next to the editable rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PresetRulesJson {
    pub allow_prefixes: Vec<Vec<String>>,
    pub leading_options: Vec<String>,
    pub max_extra_positionals: Option<u32>,
    pub deny_prefixes: Vec<Vec<String>>,
    pub deny_options: Vec<String>,
    pub deny_tokens: Vec<String>,
    pub approve_prefixes: Vec<Vec<String>>,
    pub approve_tokens_ci: Vec<String>,
    pub path_exempt_prefixes: Vec<Vec<String>>,
    pub static_env: BTreeMap<String, String>,
    pub required_static_env: Vec<String>,
    pub immutable_env: BTreeMap<String, String>,
    pub env_allowlist: Vec<String>,
    pub force_stdin_false: bool,
    pub getopt_long: bool,
}

/// Projection of `effective_rules(name, rule, ModeKind::HostH, &[])`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EffectiveJson {
    pub allow_prefixes: Vec<Vec<String>>,
    pub sole_options: Vec<String>,
    pub leading_options: Vec<String>,
    pub deny_prefixes: Vec<Vec<String>>,
    pub deny_options: Vec<String>,
    pub deny_tokens: Vec<String>,
    pub approve_prefixes: Vec<Vec<String>>,
    pub approve_tokens: Vec<String>,
    pub approve_tokens_ci: Vec<String>,
    pub path_exempt_prefixes: Vec<Vec<String>>,
    pub max_extra_positionals: Option<u32>,
    pub deny_shell_meta: bool,
    pub approve_all: bool,
    pub stdin_allowed: bool,
}

/// One configured tool, as sent to the Mac.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolView {
    pub name: String,
    pub fixed: FixedJson,
    pub rules: ToolRules,
    pub preset_rules: Option<PresetRulesJson>,
    pub effective: EffectiveJson,
}

fn invalid(msg: impl Into<String>) -> PvError {
    PvError::new(ErrorCode::PolicyInvalid, msg)
}

fn strs(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_owned()).collect()
}

fn prefixes(v: &[&[&str]]) -> Vec<Vec<String>> {
    v.iter().map(|p| strs(p)).collect()
}

fn pairs(v: &[(&str, &str)]) -> BTreeMap<String, String> {
    v.iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

/// The TOML spelling of an env value (`secret:<n>` / `literal:<v>`).
pub fn env_spelling(v: &EnvValue) -> String {
    match v {
        EnvValue::Secret(n) => format!("secret:{n}"),
        EnvValue::Literal(l) => format!("literal:{l}"),
    }
}

/// The editable fields of `rule`.
pub fn tool_rules_from(rule: &ToolRule) -> ToolRules {
    let a = &rule.args;
    ToolRules {
        approve_all: rule.approve_all,
        allow_git_workspace: rule.allow_git_workspace,
        workspaces: rule.workspaces.clone(),
        home: rule.home,
        stdin: rule.stdin,
        pass_env: rule.pass_env.clone(),
        env: rule
            .env
            .iter()
            .map(|(k, v)| (k.clone(), env_spelling(v)))
            .collect(),
        args: ArgRulesJson {
            allow_prefixes: a.allow_prefixes.clone(),
            approve_prefixes: a.approve_prefixes.clone(),
            deny_prefixes: a.deny_prefixes.clone(),
            deny_options: a.deny_options.clone(),
            deny_tokens: a.deny_tokens.clone(),
            approve_tokens: a.approve_tokens.clone(),
            approve_tokens_ci: a.approve_tokens_ci.clone(),
            sole_options: a.sole_options.clone(),
            leading_options: a.leading_options.clone(),
            path_exempt_prefixes: a.path_exempt_prefixes.clone(),
            max_extra_positionals: a.max_extra_positionals,
            deny_shell_meta: a.deny_shell_meta,
        },
    }
}

/// The fixed fields of `rule`.
fn fixed_json(rule: &ToolRule) -> FixedJson {
    FixedJson {
        mode: rule.mode,
        exec: rule.exec.clone(),
        sha256: rule.sha256.clone(),
        interpreter: rule.interpreter.clone(),
        interpreter_sha256: rule.interpreter_sha256.clone(),
        preset: rule.preset,
    }
}

/// A copy of `rule` with every editable field replaced by `rules`. `mode`,
/// `exec`, `sha256`, `interpreter*` and `preset` are kept.
pub fn apply_rules(rule: &ToolRule, rules: &ToolRules) -> PvResult<ToolRule> {
    let mut env = BTreeMap::new();
    for (k, v) in &rules.env {
        let value = EnvValue::try_from(v.clone()).map_err(|e| {
            invalid(format!(
                "env {}: {}",
                crate::tty::escape_display(k),
                e.message
            ))
        })?;
        env.insert(k.clone(), value);
    }
    let a = &rules.args;
    Ok(ToolRule {
        approve_all: rules.approve_all,
        allow_git_workspace: rules.allow_git_workspace,
        workspaces: rules.workspaces.clone(),
        home: rules.home,
        stdin: rules.stdin,
        pass_env: rules.pass_env.clone(),
        env,
        args: ArgRules {
            allow_prefixes: a.allow_prefixes.clone(),
            sole_options: a.sole_options.clone(),
            leading_options: a.leading_options.clone(),
            deny_prefixes: a.deny_prefixes.clone(),
            deny_options: a.deny_options.clone(),
            deny_tokens: a.deny_tokens.clone(),
            approve_prefixes: a.approve_prefixes.clone(),
            approve_tokens: a.approve_tokens.clone(),
            approve_tokens_ci: a.approve_tokens_ci.clone(),
            path_exempt_prefixes: a.path_exempt_prefixes.clone(),
            max_extra_positionals: a.max_extra_positionals,
            deny_shell_meta: a.deny_shell_meta,
        },
        ..rule.clone()
    })
}

/// Builds a [`ToolRule`] from its fixed and editable parts.
pub fn to_tool_rule(fixed: &FixedJson, rules: &ToolRules) -> PvResult<ToolRule> {
    let base = ToolRule {
        mode: fixed.mode,
        exec: fixed.exec.clone(),
        sha256: fixed.sha256.clone(),
        interpreter: fixed.interpreter.clone(),
        interpreter_sha256: fixed.interpreter_sha256.clone(),
        preset: fixed.preset,
        home: HomeMode::default(),
        stdin: true,
        workspaces: Vec::new(),
        pass_env: Vec::new(),
        approve_all: false,
        allow_git_workspace: false,
        env: BTreeMap::new(),
        args: ArgRules::default(),
    };
    apply_rules(&base, rules)
}

/// A compiled-in preset as JSON.
pub fn preset_rules_json(p: &Preset) -> PresetRulesJson {
    PresetRulesJson {
        allow_prefixes: prefixes(p.allow_prefixes),
        leading_options: strs(p.leading_options),
        max_extra_positionals: p.max_extra_positionals,
        deny_prefixes: prefixes(p.deny_prefixes),
        deny_options: strs(p.deny_options),
        deny_tokens: strs(p.deny_tokens),
        approve_prefixes: prefixes(p.approve_prefixes),
        approve_tokens_ci: strs(p.approve_tokens_ci),
        path_exempt_prefixes: prefixes(p.path_exempt_prefixes),
        static_env: pairs(p.static_env),
        required_static_env: strs(p.required_static_env),
        immutable_env: pairs(p.immutable_env),
        env_allowlist: strs(p.env_allowlist),
        force_stdin_false: p.force_stdin_false,
        getopt_long: p.getopt_long,
    }
}

/// Mode H effective rules of `rule` without project manifests.
pub fn effective_json(name: &str, rule: &ToolRule) -> PvResult<EffectiveJson> {
    let eff = effective_rules(name, rule, ModeKind::HostH, &[]).map_err(|d| {
        invalid(format!(
            "tools.{}: {}",
            crate::tty::escape_display(name),
            d.message
        ))
    })?;
    let force_stdin_false = rule.preset.is_some_and(|p| preset(p).force_stdin_false);
    Ok(EffectiveJson {
        allow_prefixes: eff.allow_sets.into_iter().next().unwrap_or_default(),
        sole_options: eff.sole_options,
        leading_options: eff.leading_options,
        deny_prefixes: eff.deny_prefixes,
        deny_options: eff.deny_options,
        deny_tokens: eff.deny_tokens,
        approve_prefixes: eff.approve_prefixes,
        approve_tokens: eff.approve_tokens,
        approve_tokens_ci: eff.approve_tokens_ci,
        path_exempt_prefixes: eff.path_exempt_prefixes,
        max_extra_positionals: eff.max_extra_positionals,
        deny_shell_meta: eff.deny_shell_meta,
        approve_all: eff.approve_all,
        stdin_allowed: rule.stdin && !force_stdin_false,
    })
}

/// The full view of one tool.
pub fn tool_view(name: &str, rule: &ToolRule) -> PvResult<ToolView> {
    Ok(ToolView {
        name: name.to_owned(),
        fixed: fixed_json(rule),
        rules: tool_rules_from(rule),
        preset_rules: rule.preset.map(|p| preset_rules_json(preset(p))),
        effective: effective_json(name, rule)?,
    })
}

/// Every configured tool, sorted by name.
pub fn tool_views(policy: &GlobalPolicy) -> PvResult<Vec<ToolView>> {
    policy
        .tools
        .iter()
        .map(|(name, rule)| tool_view(name, rule))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::toml_lines::parse_policy;

    const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn policy(body: &str) -> GlobalPolicy {
        parse_policy(&format!("schema = 1\nversion = 1\n{body}")).unwrap()
    }

    fn rich() -> GlobalPolicy {
        policy(&format!(
            "[tools.gh]\nexec = \"/usr/bin/gh\"\nsha256 = \"{SHA}\"\npreset = \"gh\"\n\
             home = \"inherit\"\nstdin = false\nworkspaces = [\"/srv/**\"]\n\
             pass_env = [\"LANG\"]\napprove_all = true\nallow_git_workspace = true\n\
             [tools.gh.env]\nGH_TOKEN = \"secret:gh-token\"\nNOTE = \"literal:x\"\nBARE = \"y\"\n\
             [tools.gh.args]\nallow_prefixes = [[\"pr\", \"list\"]]\n\
             approve_prefixes = [[\"pr\", \"merge\"]]\ndeny_prefixes = [[\"auth\"]]\n\
             deny_options = [\"--web\"]\ndeny_tokens = [\"*evil*\"]\napprove_tokens = [\"--force\"]\n\
             approve_tokens_ci = [\"*drop*\"]\nsole_options = []\nleading_options = [\"-R\"]\n\
             path_exempt_prefixes = [[\"api\"]]\nmax_extra_positionals = 3\ndeny_shell_meta = false\n"
        ))
    }

    fn plain() -> GlobalPolicy {
        policy(&format!(
            "[tools.mytool]\nexec = \"/opt/mytool\"\nsha256 = \"{SHA}\"\n\
             [tools.mytool.args]\nallow_prefixes = [[\"x\"]]\n"
        ))
    }

    #[test]
    fn tool_rules_round_trip_through_apply_rules() {
        for p in [rich(), plain()] {
            for rule in p.tools.values() {
                let rules = tool_rules_from(rule);
                // Applying onto a rule with different editable fields still
                // yields the original.
                let mut other = rule.clone();
                other.approve_all = !other.approve_all;
                other.env.clear();
                other.args = ArgRules::default();
                assert_eq!(&apply_rules(&other, &rules).unwrap(), rule);
            }
        }
        let p = rich();
        let mut rules = tool_rules_from(&p.tools["gh"]);
        rules.env.insert("X".into(), "secret:Bad Name".into());
        assert_eq!(
            apply_rules(&p.tools["gh"], &rules).unwrap_err().code,
            ErrorCode::PolicyInvalid
        );
    }

    #[test]
    fn env_spelling_secret_literal_and_bare() {
        assert_eq!(env_spelling(&EnvValue::Secret("s".into())), "secret:s");
        assert_eq!(env_spelling(&EnvValue::Literal("v".into())), "literal:v");
        assert_eq!(
            env_spelling(&EnvValue::Literal("secret:x".into())),
            "literal:secret:x"
        );
        let rules = tool_rules_from(&rich().tools["gh"]);
        assert_eq!(rules.env["GH_TOKEN"], "secret:gh-token");
        assert_eq!(rules.env["NOTE"], "literal:x");
        assert_eq!(rules.env["BARE"], "literal:y");
    }

    #[test]
    fn effective_json_projects_host_h() {
        let p = policy(&format!(
            "[tools.gh]\nexec = \"/usr/bin/gh\"\nsha256 = \"{SHA}\"\npreset = \"gh\"\n\
             [tools.gh.args]\ndeny_options = [\"--web\"]\napprove_tokens = [\"--force\"]\n"
        ));
        let rule = &p.tools["gh"];
        let eff = effective_rules("gh", rule, ModeKind::HostH, &[]).unwrap();
        let j = effective_json("gh", rule).unwrap();
        assert_eq!(j.allow_prefixes, eff.allow_sets[0]);
        assert_eq!(
            j.allow_prefixes,
            prefixes(preset(PresetName::Gh).allow_prefixes)
        );
        assert_eq!(j.sole_options, vec!["--help", "--version"]);
        assert_eq!(j.leading_options, eff.leading_options);
        assert_eq!(j.deny_prefixes, eff.deny_prefixes);
        assert_eq!(j.deny_options, eff.deny_options);
        assert!(j.deny_options.contains(&"--web".to_owned()));
        assert_eq!(j.deny_tokens, eff.deny_tokens);
        assert_eq!(j.approve_prefixes, eff.approve_prefixes);
        assert_eq!(j.approve_tokens, vec!["--force"]);
        assert_eq!(j.approve_tokens_ci, eff.approve_tokens_ci);
        assert_eq!(j.path_exempt_prefixes, eff.path_exempt_prefixes);
        assert_eq!(j.max_extra_positionals, eff.max_extra_positionals);
        assert!(j.deny_shell_meta && !j.approve_all && j.stdin_allowed);
        assert_eq!(j.stdin_allowed, eff.stdin_allowed);

        let p = policy(&format!(
            "[tools.psql]\nexec = \"/usr/bin/psql\"\nsha256 = \"{SHA}\"\npreset = \"psql\"\n\
             stdin = true\n[tools.psql.env]\nPGHOST = \"literal:db\"\n"
        ));
        let j = effective_json("psql", &p.tools["psql"]).unwrap();
        assert!(!j.stdin_allowed);
    }

    #[test]
    fn preset_rules_json_includes_required_static_env_and_getopt_long() {
        let psql = preset(PresetName::Psql);
        let j = preset_rules_json(psql);
        assert!(j.getopt_long && j.force_stdin_false);
        assert_eq!(j.required_static_env, strs(psql.required_static_env));
        assert_eq!(j.static_env, pairs(psql.static_env));
        assert_eq!(j.immutable_env, pairs(psql.immutable_env));
        assert_eq!(j.env_allowlist, strs(psql.env_allowlist));
        let s = serde_json::to_string(&j).unwrap();
        assert!(s.contains("\"required_static_env\":"), "{s}");
        assert!(s.contains("\"getopt_long\":true"), "{s}");
        assert!(!preset_rules_json(preset(PresetName::Gh)).getopt_long);
    }

    #[test]
    fn tool_view_json_shape() {
        let views = tool_views(&plain()).unwrap();
        assert_eq!(views.len(), 1);
        let s = serde_json::to_string(&views[0]).unwrap();
        let order = [
            "\"name\":",
            "\"fixed\":",
            "\"rules\":",
            "\"preset_rules\":",
            "\"effective\":",
        ];
        let pos: Vec<usize> = order.iter().map(|k| s.find(k).unwrap()).collect();
        assert!(pos.windows(2).all(|w| w[0] < w[1]), "{s}");
        assert!(
            s.starts_with("{\"name\":\"mytool\",\"fixed\":{\"mode\":\"brokered_exec\","),
            "{s}"
        );
        assert!(s.contains("\"sole_options\":null"), "{s}");
        assert!(s.contains("\"preset_rules\":null"), "{s}");
        assert!(
            s.contains("\"interpreter\":null,\"interpreter_sha256\":null,\"preset\":null"),
            "{s}"
        );
        assert!(s.contains("\"home\":\"isolated\""), "{s}");
        let back: ToolView = serde_json::from_str(&s).unwrap();
        assert_eq!(back, views[0]);

        let views = tool_views(&rich()).unwrap();
        let s = serde_json::to_string(&views[0]).unwrap();
        assert!(s.contains("\"preset\":\"gh\""), "{s}");
        assert!(s.contains("\"preset_rules\":{\"allow_prefixes\":"), "{s}");
        assert!(s.contains("\"sole_options\":[]"), "{s}");
        assert!(s.contains("\"home\":\"inherit\""), "{s}");
    }

    fn rules_json() -> serde_json::Value {
        serde_json::to_value(tool_rules_from(&plain().tools["mytool"])).unwrap()
    }

    #[test]
    fn tool_rules_rejects_unknown_fields() {
        let mut v = rules_json();
        v["extra"] = serde_json::json!(1);
        assert!(serde_json::from_value::<ToolRules>(v).is_err());
        let mut v = rules_json();
        v["args"]["extra"] = serde_json::json!(1);
        assert!(serde_json::from_value::<ToolRules>(v).is_err());
        let mut v = rules_json();
        v["home"] = serde_json::json!("bogus");
        assert!(serde_json::from_value::<ToolRules>(v).is_err());
        assert!(serde_json::from_value::<ToolRules>(rules_json()).is_ok());
    }

    #[test]
    fn missing_optional_args_default_to_null() {
        let mut v = rules_json();
        let args = v["args"].as_object_mut().unwrap();
        args.remove("sole_options");
        args.remove("max_extra_positionals");
        let r: ToolRules = serde_json::from_value(v).unwrap();
        assert_eq!(r.args.sole_options, None);
        assert_eq!(r.args.max_extra_positionals, None);
        // A required key is still required.
        let mut v = rules_json();
        v["args"].as_object_mut().unwrap().remove("deny_tokens");
        assert!(serde_json::from_value::<ToolRules>(v).is_err());
        // FixedJson options default too.
        let f: FixedJson = serde_json::from_str(&format!(
            "{{\"mode\":\"brokered_exec\",\"exec\":\"/x\",\"sha256\":\"{SHA}\"}}"
        ))
        .unwrap();
        assert!(f.interpreter.is_none() && f.interpreter_sha256.is_none() && f.preset.is_none());
    }

    #[test]
    fn to_tool_rule_round_trip() {
        for p in [rich(), plain()] {
            for (name, rule) in &p.tools {
                let v = tool_view(name, rule).unwrap();
                assert_eq!(&to_tool_rule(&v.fixed, &v.rules).unwrap(), rule);
            }
        }
    }
}

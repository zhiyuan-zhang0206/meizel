use crate::model::{Code, Diagnostic};
use crate::policy::{POLICY, Policy};
use crate::universe::Universe;
use rustc_hash::FxHashSet;

pub fn check_comments(
    universe: &Universe,
    policy: &Policy,
    _changed: Option<&FxHashSet<String>>,
) -> Vec<Diagnostic> {
    let mode_vals = policy.names("comments", "mode");
    let mode = mode_vals.first().map(|s| s.as_str()).unwrap_or("off");
    if mode == "off" {
        return Vec::new();
    }
    if !matches!(mode, "ratchet" | "strict") {
        return vec![Diagnostic::plain(
            POLICY,
            policy.line_of("mode", Some("comments")),
            Code::PolicySyntax,
            format!(
                "[comments] mode must be off, ratchet or strict, not {}",
                crate::model::py_repr(mode)
            ),
        )];
    }
    let baseline = policy
        .names("comments", "baseline")
        .into_iter()
        .next()
        .unwrap_or_default();
    if mode == "ratchet" && baseline.is_empty() {
        return vec![Diagnostic::with_hints(
            POLICY,
            policy.line_of("mode", Some("comments")),
            Code::PolicySyntax,
            "[comments] baseline is required when mode = \"ratchet\"",
            vec!["set baseline = \"meizel.comments_baseline.json\" under [comments]".to_string()],
        )];
    }
    if mode == "ratchet" && !universe.files.contains(&baseline) {
        return vec![Diagnostic::with_hints(
            &baseline,
            1,
            Code::CommentRatchetStale,
            format!(
                "comment baseline {} does not exist",
                crate::model::py_repr(&baseline)
            ),
            vec![format!(
                "run `python -m meizel comments record` to create {baseline}"
            )],
        )];
    }
    Vec::new()
}

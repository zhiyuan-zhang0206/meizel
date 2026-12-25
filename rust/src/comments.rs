use rustc_hash::FxHashSet;

use crate::model::Diagnostic;
use crate::policy::Policy;
use crate::universe::Universe;

pub fn check_comments(
    universe: &Universe,
    policy: &Policy,
    changed: Option<&FxHashSet<String>>,
) -> Vec<Diagnostic> {
    crate::cmd_comments::check_comments_full(universe, policy, changed)
}

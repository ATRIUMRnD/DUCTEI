//! Repeat-call guard.
//!
//! Idea taken from llama-agent's doom-loop detection (gary149/llama-agent, MIT): a model that keeps
//! asking for the exact same tool call is stuck, and running it again only burns a model call and a
//! preset run. Rewritten small for this loop: pure, no model, no clock, no I/O.
//!
//! The guard reads only what is already on disk (the thread history), so it holds across a process
//! restart like everything else in this agent. A refused call is never dispatched.

use crate::Entry;
use serde_json::Value;

/// How many identical calls in a row may run. The next identical call is refused.
pub const MAX_SAME_CALL: usize = 2;

/// What counts as "the same call". The dispatcher pins the working folder for every preset, so a
/// model that only changes `cwd` is still repeating itself: when the args carry a preset `name`,
/// the key is the tool plus that name. Anything else is keyed on the tool plus the whole args.
pub fn call_key(tool: &str, args: &Value) -> String {
    match args.get("name").and_then(Value::as_str) {
        Some(n) => format!("{tool}:{n}"),
        None => format!("{tool}:{args}"),
    }
}

/// `Some(reason)` when running `tool` with `args` now would be one identical call too many.
///
/// Counts the unbroken run of identical tool calls at the end of the history. Tool results in
/// between do not break the run. A different call, a user message or an assistant report does, so
/// a new instruction may legitimately repeat an earlier call.
pub fn repeated_call(history: &[Entry], tool: &str, args: &Value) -> Option<String> {
    let key = call_key(tool, args);
    let mut run = 0;
    for e in history.iter().rev() {
        match e {
            Entry::ToolResult { .. } => {}
            Entry::ToolCall { tool: t, args: a, .. } if call_key(t, a) == key => run += 1,
            _ => break,
        }
    }
    (run >= MAX_SAME_CALL).then(|| format!("{key} was already requested {run} times in a row"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn call(id: &str, name: &str, cwd: &str) -> Entry {
        Entry::ToolCall { call_id: id.into(), tool: "run_preset".into(), args: json!({"name": name, "cwd": cwd}) }
    }

    fn res(id: &str) -> Entry {
        Entry::ToolResult { call_id: id.into(), tool: "run_preset".into(), output: "ok".into() }
    }

    /// `n` finished calls of the same preset, oldest first.
    fn history_of(n: usize, name: &str) -> Vec<Entry> {
        (0..n).flat_map(|i| [call(&i.to_string(), name, "D:\\ATRIUM"), res(&i.to_string())]).collect()
    }

    #[test]
    fn the_call_after_the_limit_is_refused() {
        let a = json!({"name": "git_status"});
        assert!(repeated_call(&history_of(MAX_SAME_CALL - 1, "git_status"), "run_preset", &a).is_none());
        let why = repeated_call(&history_of(MAX_SAME_CALL, "git_status"), "run_preset", &a).unwrap();
        assert!(why.contains("run_preset:git_status") && why.contains(&format!("{MAX_SAME_CALL} times")), "{why}");
    }

    #[test]
    fn changing_only_the_folder_is_still_a_repeat() {
        let a = json!({"name": "git_status", "cwd": "D:\\ATRIUM\\DUCTEI"});
        assert!(repeated_call(&history_of(MAX_SAME_CALL, "git_status"), "run_preset", &a).is_some());
    }

    #[test]
    fn a_different_preset_is_not_a_repeat() {
        let a = json!({"name": "fleet_status"});
        assert!(repeated_call(&history_of(MAX_SAME_CALL, "git_status"), "run_preset", &a).is_none());
    }

    #[test]
    fn a_different_call_in_between_breaks_the_run() {
        let mut h = history_of(MAX_SAME_CALL, "git_status");
        h.push(call("x", "fleet_status", "D:\\ATRIUM"));
        h.push(res("x"));
        assert!(repeated_call(&h, "run_preset", &json!({"name": "git_status"})).is_none());
    }

    #[test]
    fn a_new_user_message_or_a_report_resets_the_count() {
        let a = json!({"name": "git_status"});
        let mut h = history_of(MAX_SAME_CALL, "git_status");
        h.push(Entry::User { text: "again please".into() });
        assert!(repeated_call(&h, "run_preset", &a).is_none());
        let mut h = history_of(MAX_SAME_CALL, "git_status");
        h.push(Entry::Assistant { text: "done".into() });
        assert!(repeated_call(&h, "run_preset", &a).is_none());
    }

    #[test]
    fn calls_without_a_name_are_keyed_on_the_whole_args() {
        let one = |n: u32| Entry::ToolCall { call_id: n.to_string(), tool: "other".into(), args: json!({"x": 1}) };
        let h: Vec<Entry> = (0..MAX_SAME_CALL as u32).map(one).collect();
        assert!(repeated_call(&h, "other", &json!({"x": 1})).is_some());
        assert!(repeated_call(&h, "other", &json!({"x": 2})).is_none());
        assert!(repeated_call(&h, "another", &json!({"x": 1})).is_none());
    }
}

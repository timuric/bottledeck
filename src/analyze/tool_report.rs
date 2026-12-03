//! Deep-dive diagnostic report for a single CLI tool (e.g. `mise`, `git`, `cargo`, `gh`,
//! `mise run preview`) or non-shell/MCP tool (e.g. `quineos`, `quineos_browser`).
//!
//! Surfaces a tool's problematic commands across every dimension in one view:
//! wall-clock time, effective context tokens & output truncation, error clusters,
//! sandbox friction, retry/flag thrash, polling & repeat-burst patterns, pipe-stripping,
//! help tax, post-command rebounds, and per-harness asymmetry.

use super::{
    CommandStat, ErrorCluster, HelpUsage, PipeStripStat, SPAN_SELECT_COLS, SpanRow,
    classify_sandbox_error, dedup_wrap_spans, effective_context_tokens, format_compact,
    format_duration_human, format_harness_breakdown, harness_key, is_actual_polling_cmd,
    is_help_invocation, is_normal_vcs_workflow_cmd, map_span_row, mode_str, percentile_i64, round1,
    round3, truncate,
};
use crate::config::TimeRange;
use crate::context::{pipe_purpose, pipe_purpose_label};
use crate::shell::clean_error_preview;
use anyhow::Result;
use chrono::Utc;
use regex::Regex;
use rusqlite::{Connection, params};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::OnceLock;

#[derive(Debug, Clone, Default, Serialize)]
pub struct ToolSummary {
    pub matched_command_runs: usize,
    pub matched_tool_calls: usize,
    pub sessions: usize,
    pub total_scope_command_runs: usize,
    pub run_share: f64,
    pub distinct_templates: usize,
    pub total_wait_s: f64,
    pub wait_share: f64,
    pub p50_wait_s: f64,
    pub p95_wait_s: Option<f64>,
    pub total_stdout_tokens: i64,
    pub effective_tokens: i64,
    pub effective_token_share: f64,
    pub total_raw_stdout_bytes: i64,
    pub max_raw_stdout_bytes: i64,
    pub truncated_count: usize,
    pub truncated_rate: f64,
    pub error_count: usize,
    pub error_rate: f64,
    pub sandbox_error_count: usize,
    pub retry_thrash_count: usize,
    pub piped_count: usize,
    pub piped_rate: f64,
    pub help_calls: usize,
    pub broken_help_calls: usize,
    pub rebound_count: usize,
    pub polling_sessions: usize,
    pub polling_calls: usize,
    pub polling_wait_s: f64,
    pub by_harness: BTreeMap<String, usize>,
    pub harness_summary: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ToolHarnessBreakdown {
    pub harness: String,
    pub runs: usize,
    pub sessions: usize,
    pub error_count: usize,
    pub error_rate: f64,
    pub sandbox_errors: usize,
    pub truncated_count: usize,
    pub effective_tokens: i64,
    pub total_wait_s: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ToolSandboxCluster {
    pub kind: String,
    pub errors: usize,
    pub sessions: usize,
    pub retried_ok: usize,
    pub retry_ok_rate: f64,
    pub by_harness: BTreeMap<String, usize>,
    pub harness_summary: String,
    pub top_templates: Vec<String>,
    pub sample_stderr: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ToolRetryPair {
    pub from_template: String,
    pub to_template: String,
    pub count: usize,
    pub sessions: usize,
    pub by_harness: BTreeMap<String, usize>,
    pub harness_summary: String,
    pub sample_stderr: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ToolPollingPattern {
    pub cmd_template: String,
    pub pattern_kind: String,
    pub dominant_shape: String,
    pub shape_label: String,
    pub shape_counts: BTreeMap<String, usize>,
    pub sessions: usize,
    pub total_calls: usize,
    pub avg_calls_per_session: f64,
    pub max_in_session: usize,
    pub max_consecutive: usize,
    pub error_calls: usize,
    pub total_wait_s: f64,
    pub effective_tokens: i64,
    pub by_harness: BTreeMap<String, usize>,
    pub harness_summary: String,
    pub sample_trace: String,
    pub suggestion: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ToolReboundStat {
    pub cmd_template: String,
    pub rebounds: usize,
    pub sessions: usize,
    pub by_harness: BTreeMap<String, usize>,
    pub harness_summary: String,
    pub top_followups: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ToolCallSummary {
    pub tool_name: String,
    pub is_mcp: bool,
    pub calls: usize,
    pub sessions: usize,
    pub error_count: usize,
    pub error_rate: f64,
    pub truncated_count: usize,
    pub total_output_tokens: i64,
    pub avg_output_bytes: i64,
    pub total_wait_s: f64,
    pub p50_wait_s: f64,
    pub max_in_session: usize,
    pub max_consecutive: usize,
    pub burst_sessions: usize,
    pub by_harness: BTreeMap<String, usize>,
    pub harness_summary: String,
    pub sample_error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AvailableToolHint {
    pub name: String,
    pub kind: String,
    pub runs: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct ToolReport {
    pub tool: String,
    pub scope: String,
    pub repo_id: Option<String>,
    pub window: String,
    pub generated_at: String,
    pub summary: ToolSummary,
    pub highlights: Vec<String>,
    pub by_harness: Vec<ToolHarnessBreakdown>,
    pub slowest: Vec<CommandStat>,
    pub top_tokens: Vec<CommandStat>,
    pub top_errors: Vec<ErrorCluster>,
    pub sandbox_friction: Vec<ToolSandboxCluster>,
    pub retry_thrash: Vec<ToolRetryPair>,
    pub polling_patterns: Vec<ToolPollingPattern>,
    pub repeat_patterns: Vec<ToolPollingPattern>,
    pub pipe_stripping: Vec<PipeStripStat>,
    pub help_lookups: Vec<HelpUsage>,
    pub rebounds: Vec<ToolReboundStat>,
    pub non_shell_tools: Vec<ToolCallSummary>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub available_tools: Vec<AvailableToolHint>,
}

fn bin_basename(bin: &str) -> &str {
    bin.rsplit('/').next().unwrap_or(bin)
}

/// Match a shell command span against the user's tool selector.
///
/// Single-token queries (e.g. `mise`, `git`, `cargo`) match `cmd_bin` (or its basename) or a
/// template starting with that token. Multi-token queries (e.g. `mise run`, `git worktree`)
/// match exact or prefix `cmd_template`.
pub fn matches_command(cmd_bin: &str, cmd_template: &str, query: &str) -> bool {
    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() {
        return false;
    }
    let tpl = cmd_template.trim().to_ascii_lowercase();
    if q.contains(char::is_whitespace) {
        return tpl == q
            || tpl
                .strip_prefix(&q)
                .is_some_and(|rest| rest.starts_with(' ') || rest.starts_with(':'));
    }
    let bin = cmd_bin.trim().to_ascii_lowercase();
    let base = bin_basename(&bin);
    bin == q
        || base == q
        || tpl == q
        || tpl
            .strip_prefix(&q)
            .is_some_and(|rest| rest.starts_with(' '))
}

/// Match a non-shell / MCP tool name against the user's tool selector.
pub fn matches_tool_call(tool_name: &str, query: &str) -> bool {
    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() || q.contains(char::is_whitespace) {
        return false;
    }
    let name = tool_name.trim().to_ascii_lowercase();
    if name == q {
        return true;
    }
    if name
        .strip_prefix("mcp:")
        .and_then(|rest| rest.strip_prefix(&q))
        .is_some_and(|after| after.is_empty() || after.starts_with(':') || after.starts_with('_'))
    {
        return true;
    }
    if name
        .strip_prefix(&q)
        .is_some_and(|after| after.starts_with('_') || after.starts_with(':'))
    {
        return true;
    }
    name.rsplit(':').next().is_some_and(|leaf| leaf == q)
}

fn short_timeout_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?:--timeout|--wait|--until|-t)[ =](\d+)").expect("valid short timeout regex")
    })
}

fn sleep_secs_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\bsleep\s+(\d+(?:\.\d+)?)").expect("valid sleep regex"))
}

fn call_target_norm(raw: &str) -> String {
    raw.split_whitespace()
        .filter(|t| !t.starts_with('-') && t.parse::<f64>().is_err())
        .collect::<Vec<_>>()
        .join(" ")
}

fn has_polling_hint(sp: &SpanRow) -> bool {
    if is_actual_polling_cmd(&sp.cmd_template, &sp.category) {
        return true;
    }
    let raw = sp.raw_redacted.to_ascii_lowercase();
    raw.contains("--wait")
        || raw.contains("--until")
        || raw.contains("--watch")
        || raw.contains("--follow")
}

fn short_session_label(sid: &str) -> String {
    if let Some((prefix, rest)) = sid.split_once(':') {
        let short_prefix = match prefix {
            "antigravity" => "agy",
            "claude-code" => "claude",
            other => other,
        };
        let short_id = &rest[..rest.len().min(8)];
        format!("{short_prefix}:{short_id}")
    } else {
        sid[..sid.len().min(10)].to_string()
    }
}

fn classify_session_poll_shape(all_spans: &[&SpanRow], indices: &[usize]) -> &'static str {
    let n = indices.len();
    if n <= 1 {
        return "one_off";
    }
    let short_timeout = indices
        .iter()
        .filter(|&&i| {
            let raw = &all_spans[i].raw_redacted;
            short_timeout_re()
                .captures(raw)
                .and_then(|c| c[1].parse::<u64>().ok())
                .is_some_and(|t| t <= 5)
                || sleep_secs_re()
                    .captures(raw)
                    .and_then(|c| c[1].parse::<f64>().ok())
                    .is_some_and(|s| s <= 10.0)
        })
        .count();
    if short_timeout >= 2 && short_timeout * 2 >= n {
        return "short_timeout";
    }

    // Effective gap between consecutive occurrences: ignore `sleep` commands sitting between polls.
    let gap_between = |a: usize, b: usize| -> usize {
        ((a + 1)..b)
            .filter(|&k| all_spans[k].cmd_bin != "sleep")
            .count()
    };

    let targets: Vec<String> = indices
        .iter()
        .map(|&i| call_target_norm(&all_spans[i].raw_redacted))
        .collect();
    let tight_same = indices
        .windows(2)
        .enumerate()
        .filter(|(wi, w)| gap_between(w[0], w[1]) <= 1 && targets[*wi] == targets[*wi + 1])
        .count();
    if n >= 3 && tight_same * 2 >= n - 1 {
        return "tight_retry";
    }

    let mut fan_out_nodes: HashSet<usize> = HashSet::new();
    for (wi, w) in indices.windows(2).enumerate() {
        if gap_between(w[0], w[1]) <= 1 && targets[wi] != targets[wi + 1] {
            fan_out_nodes.insert(w[0]);
            fan_out_nodes.insert(w[1]);
        }
    }
    if fan_out_nodes.len() >= 3 && fan_out_nodes.len() * 2 >= n {
        return "fan_out";
    }

    let distinct_raw: HashSet<&str> = indices
        .iter()
        .map(|&i| all_spans[i].raw_redacted.trim())
        .collect();
    if (n - distinct_raw.len()) * 4 < n {
        return "per_item";
    }

    "repeat_check"
}

fn shape_label_and_suggestion(
    shape: &str,
    tpl: &str,
    pattern_kind: &str,
) -> (&'static str, String) {
    if pattern_kind == "retry_burst" {
        return (
            "Retry burst",
            format!(
                "Agents repeatedly re-run `{tpl}` after failures — check stderr hints, exit codes, or sandbox/prereq checks."
            ),
        );
    }
    match shape {
        "short_timeout" => (
            "Short-timeout retry",
            format!(
                "`{tpl}` is called with short waits/timeouts (≤5s) — raise default wait timeout or make it block until completion."
            ),
        ),
        "tight_retry" => (
            "Tight retry",
            format!(
                "`{tpl}` is repeated back-to-back on the same target — add a blocking `--wait` mode or notify on state change."
            ),
        ),
        "fan_out" => (
            "Fan-out check-ins",
            format!(
                "`{tpl}` checks targets one by one back-to-back — support batching multiple targets or `--all` in one call."
            ),
        ),
        "per_item" => (
            "One call per item",
            "Each call targets a distinct item/argument; usually benign unless a batch flag would save turns."
                .to_string(),
        ),
        _ => (
            "Repeated checks",
            format!(
                "`{tpl}` recurs across the session — inspect whether a single blocking wait, summary mode, or cached state avoids re-running it."
            ),
        ),
    }
}

fn max_consecutive_streak(all_spans: &[&SpanRow], indices: &[usize]) -> usize {
    if indices.is_empty() {
        return 0;
    }
    let mut best = 1usize;
    let mut cur = 1usize;
    for w in indices.windows(2) {
        let non_sleep_gap = ((w[0] + 1)..w[1])
            .filter(|&k| all_spans[k].cmd_bin != "sleep")
            .count();
        if non_sleep_gap <= 1 {
            cur += 1;
            best = best.max(cur);
        } else {
            cur = 1;
        }
    }
    best
}

struct ToolCallRow {
    session_id: String,
    agent_kind: String,
    tool_name: String,
    is_mcp: bool,
    is_error: bool,
    duration_ms: Option<i64>,
    output_bytes: i64,
    output_tokens: i64,
    is_truncated: bool,
    error_preview: Option<String>,
}

struct ScopeData {
    scope_label: String,
    sess_turns: HashMap<String, i64>,
    spans: Vec<SpanRow>,
    tool_calls: Vec<ToolCallRow>,
}

fn load_scope_data(
    conn: &Connection,
    repo_id: Option<&str>,
    range: &TimeRange,
) -> Result<ScopeData> {
    let since_ms = range.since_ms;
    let until_ms = range.upper_bound();

    let scope_label = if let Some(rid) = repo_id {
        conn.query_row(
            "SELECT COALESCE(repo_name, repo_id) FROM sessions WHERE repo_id = ?1 LIMIT 1",
            params![rid],
            |r| r.get::<_, String>(0),
        )
        .unwrap_or_else(|_| rid.to_string())
    } else {
        "all repos".to_string()
    };

    let sess_turns: HashMap<String, i64> = if let Some(rid) = repo_id {
        let mut st = conn.prepare(
            "SELECT session_id, turn_count FROM sessions
             WHERE repo_id = ?1
               AND COALESCE(started_at, ended_at, 0) >= ?2
               AND COALESCE(started_at, ended_at, 0) < ?3",
        )?;
        st.query_map(params![rid, since_ms, until_ms], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
        })?
        .flatten()
        .collect()
    } else {
        let mut st = conn.prepare(
            "SELECT session_id, turn_count FROM sessions
             WHERE COALESCE(started_at, ended_at, 0) >= ?1
               AND COALESCE(started_at, ended_at, 0) < ?2",
        )?;
        st.query_map(params![since_ms, until_ms], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
        })?
        .flatten()
        .collect()
    };

    let raw_spans: Vec<SpanRow> = if let Some(rid) = repo_id {
        let sql = format!(
            "SELECT {SPAN_SELECT_COLS}
             FROM command_spans
             WHERE repo_id = ?1
               AND started_at >= ?2 AND started_at < ?3
               AND (session_id IS NULL OR session_id IN (
                   SELECT session_id FROM sessions
                   WHERE repo_id = ?1
                     AND COALESCE(started_at, ended_at, 0) >= ?2
                     AND COALESCE(started_at, ended_at, 0) < ?3
               ))
             ORDER BY session_id, turn_idx, seq_idx, started_at"
        );
        let mut st = conn.prepare(&sql)?;
        let list: Vec<SpanRow> = st
            .query_map(params![rid, since_ms, until_ms], map_span_row)?
            .flatten()
            .collect();
        list
    } else {
        let sql = format!(
            "SELECT {SPAN_SELECT_COLS}
             FROM command_spans
             WHERE started_at >= ?1 AND started_at < ?2
               AND (session_id IS NULL OR session_id IN (
                   SELECT session_id FROM sessions
                   WHERE COALESCE(started_at, ended_at, 0) >= ?1
                     AND COALESCE(started_at, ended_at, 0) < ?2
               ))
             ORDER BY session_id, turn_idx, seq_idx, started_at"
        );
        let mut st = conn.prepare(&sql)?;
        let list: Vec<SpanRow> = st
            .query_map(params![since_ms, until_ms], map_span_row)?
            .flatten()
            .collect();
        list
    };
    let spans = dedup_wrap_spans(raw_spans);

    let tool_calls: Vec<ToolCallRow> = if let Some(rid) = repo_id {
        let mut st = conn.prepare(
            "SELECT session_id, agent_kind, tool_name, is_mcp, is_error, duration_ms,
                    output_bytes, output_tokens, is_truncated, error_preview
             FROM tool_calls
             WHERE repo_id = ?1
               AND started_at >= ?2 AND started_at < ?3
               AND session_id IN (
                   SELECT session_id FROM sessions
                   WHERE repo_id = ?1
                     AND COALESCE(started_at, ended_at, 0) >= ?2
                     AND COALESCE(started_at, ended_at, 0) < ?3
               )
             ORDER BY session_id, turn_idx, seq_idx, started_at",
        )?;
        let list: Vec<ToolCallRow> = st
            .query_map(params![rid, since_ms, until_ms], |r| {
                Ok(ToolCallRow {
                    session_id: r.get(0)?,
                    agent_kind: r.get(1)?,
                    tool_name: r.get(2)?,
                    is_mcp: r.get::<_, i64>(3)? != 0,
                    is_error: r.get::<_, i64>(4)? != 0,
                    duration_ms: r.get(5)?,
                    output_bytes: r.get(6)?,
                    output_tokens: r.get(7)?,
                    is_truncated: r.get::<_, i64>(8)? != 0,
                    error_preview: r.get(9)?,
                })
            })?
            .flatten()
            .collect();
        list
    } else {
        let mut st = conn.prepare(
            "SELECT session_id, agent_kind, tool_name, is_mcp, is_error, duration_ms,
                    output_bytes, output_tokens, is_truncated, error_preview
             FROM tool_calls
             WHERE started_at >= ?1 AND started_at < ?2
               AND session_id IN (
                   SELECT session_id FROM sessions
                   WHERE COALESCE(started_at, ended_at, 0) >= ?1
                     AND COALESCE(started_at, ended_at, 0) < ?2
               )
             ORDER BY session_id, turn_idx, seq_idx, started_at",
        )?;
        let list: Vec<ToolCallRow> = st
            .query_map(params![since_ms, until_ms], |r| {
                Ok(ToolCallRow {
                    session_id: r.get(0)?,
                    agent_kind: r.get(1)?,
                    tool_name: r.get(2)?,
                    is_mcp: r.get::<_, i64>(3)? != 0,
                    is_error: r.get::<_, i64>(4)? != 0,
                    duration_ms: r.get(5)?,
                    output_bytes: r.get(6)?,
                    output_tokens: r.get(7)?,
                    is_truncated: r.get::<_, i64>(8)? != 0,
                    error_preview: r.get(9)?,
                })
            })?
            .flatten()
            .collect();
        list
    };

    Ok(ScopeData {
        scope_label,
        sess_turns,
        spans,
        tool_calls,
    })
}

pub fn analyze_tool(
    conn: &Connection,
    repo_id: Option<&str>,
    tool_query: &str,
    range: &TimeRange,
    limit: usize,
) -> Result<ToolReport> {
    let limit = limit.max(1);
    let ScopeData {
        scope_label: scope,
        mut sess_turns,
        spans: all_spans,
        tool_calls: all_tool_calls,
    } = load_scope_data(conn, repo_id, range)?;

    // Scope denominators for share-of-repo context.
    let total_scope_runs = all_spans.len();
    let mut total_scope_wait_ms: i64 = 0;
    let mut total_scope_eff: i64 = 0;
    for sp in &all_spans {
        total_scope_wait_ms += sp.duration_ms.unwrap_or(0);
        let total_t = sp
            .session_id
            .as_deref()
            .map(|id| {
                *sess_turns
                    .entry(id.to_string())
                    .or_insert(sp.turn_idx.max(1))
            })
            .unwrap_or(sp.turn_idx.max(1));
        total_scope_eff += effective_context_tokens(sp.stdout_tokens, sp.turn_idx, total_t);
    }

    // Group full session timelines so polling gaps, retry-thrash, and rebounds see surrounding calls.
    let mut spans_by_session: HashMap<String, Vec<&SpanRow>> = HashMap::new();
    for sp in &all_spans {
        let sid = sp
            .session_id
            .clone()
            .unwrap_or_else(|| format!("orphan:{}", sp.repo_id));
        spans_by_session.entry(sid).or_default().push(sp);
    }

    // Per-template command stats + error clusters + pipe/help stats + harness breakdown.
    struct TplAcc {
        category: String,
        is_repo_cli: bool,
        runs: usize,
        errors: usize,
        truncated: usize,
        piped: usize,
        by_harness: BTreeMap<String, usize>,
        pipes: Vec<String>,
        toks: Vec<i64>,
        durs: Vec<i64>,
        unchained_durs: Vec<i64>,
        sum_toks: i64,
        sum_raw_bytes: i64,
        max_raw_bytes: i64,
        sum_eff: i64,
        sum_dur: i64,
        noises: Vec<String>,
    }
    struct ErrAcc {
        category: String,
        count: usize,
        sessions: HashSet<String>,
        by_harness: BTreeMap<String, usize>,
        codes: HashSet<i64>,
        sample_cmd: String,
        stderr: String,
    }
    struct PipeAcc {
        piped: usize,
        total: usize,
        by_harness: BTreeMap<String, usize>,
        filters: HashMap<String, usize>,
    }
    struct HelpAcc {
        calls: usize,
        sessions: HashSet<String>,
        broken: usize,
        tokens: i64,
        by_harness: BTreeMap<String, usize>,
    }
    struct HarnessAcc {
        runs: usize,
        sessions: HashSet<String>,
        errors: usize,
        sandbox_errors: usize,
        truncated: usize,
        eff: i64,
        dur_ms: i64,
    }
    struct SandboxAcc {
        errors: usize,
        sessions: HashSet<String>,
        retried_ok: usize,
        by_harness: BTreeMap<String, usize>,
        tpls: HashMap<String, usize>,
        sample_stderr: String,
    }
    struct RetryAcc {
        from: String,
        to: String,
        count: usize,
        sessions: HashSet<String>,
        by_harness: BTreeMap<String, usize>,
        sample_stderr: String,
    }
    struct ReboundAcc {
        rebounds: usize,
        sessions: HashSet<String>,
        by_harness: BTreeMap<String, usize>,
        followups: HashMap<String, usize>,
    }
    struct PollAgg {
        pattern_kind: String,
        sessions: usize,
        total_calls: usize,
        max_in_session: usize,
        max_consecutive: usize,
        error_calls: usize,
        total_ms: i64,
        total_eff: i64,
        by_harness: BTreeMap<String, usize>,
        shape_counts: BTreeMap<String, usize>,
        best_session_calls: usize,
        sample_trace: String,
    }

    let mut by_tpl: HashMap<String, TplAcc> = HashMap::new();
    let mut by_err: HashMap<String, ErrAcc> = HashMap::new();
    let mut by_pipe: HashMap<String, PipeAcc> = HashMap::new();
    let mut by_help: HashMap<String, HelpAcc> = HashMap::new();
    let mut by_harness_acc: BTreeMap<String, HarnessAcc> = BTreeMap::new();
    let mut by_sandbox: HashMap<String, SandboxAcc> = HashMap::new();
    let mut by_retry: HashMap<String, RetryAcc> = HashMap::new();
    let mut by_rebound: HashMap<String, ReboundAcc> = HashMap::new();
    let mut poll_aggs: HashMap<String, PollAgg> = HashMap::new();
    let mut repeat_aggs: HashMap<String, PollAgg> = HashMap::new();

    let mut matched_sessions: HashSet<String> = HashSet::new();
    let mut polling_session_set: HashSet<String> = HashSet::new();
    let mut matched_runs = 0usize;
    let mut all_matched_durs: Vec<i64> = Vec::new();
    let mut unchained_matched_durs: Vec<i64> = Vec::new();
    let mut sum_matched_dur: i64 = 0;
    let mut sum_matched_toks: i64 = 0;
    let mut sum_matched_eff: i64 = 0;
    let mut sum_matched_raw_bytes: i64 = 0;
    let mut max_matched_raw_bytes: i64 = 0;
    let mut sum_truncated = 0usize;
    let mut sum_errors = 0usize;
    let mut sum_sandbox_errors = 0usize;
    let mut sum_piped = 0usize;
    let mut sum_help = 0usize;
    let mut sum_broken_help = 0usize;
    let mut sum_rebounds = 0usize;
    let mut summary_by_harness: BTreeMap<String, usize> = BTreeMap::new();

    for (sid, list) in &spans_by_session {
        let mut tpl_indices: HashMap<&str, Vec<usize>> = HashMap::new();

        for (i, sp) in list.iter().enumerate() {
            if !matches_command(&sp.cmd_bin, &sp.cmd_template, tool_query) {
                continue;
            }
            matched_runs += 1;
            matched_sessions.insert(sid.clone());
            tpl_indices
                .entry(sp.cmd_template.as_str())
                .or_default()
                .push(i);

            let hkey = harness_key(sp.agent_kind.as_deref());
            *summary_by_harness.entry(hkey.clone()).or_insert(0) += 1;

            let total_t = sp
                .session_id
                .as_deref()
                .map(|id| {
                    *sess_turns
                        .entry(id.to_string())
                        .or_insert(sp.turn_idx.max(1))
                })
                .unwrap_or(sp.turn_idx.max(1));
            let eff = effective_context_tokens(sp.stdout_tokens, sp.turn_idx, total_t);
            let rb = sp.raw_stdout_bytes.max(sp.stdout_tokens.saturating_mul(4));
            let is_err = sp.exit_code.is_some_and(|c| c != 0);
            let sandbox_kind = classify_sandbox_error(sp);

            sum_matched_toks += sp.stdout_tokens;
            sum_matched_eff += eff;
            sum_matched_raw_bytes += rb;
            max_matched_raw_bytes = max_matched_raw_bytes.max(rb);
            if sp.is_truncated {
                sum_truncated += 1;
            }
            if is_err {
                sum_errors += 1;
            }
            if sandbox_kind.is_some() {
                sum_sandbox_errors += 1;
            }
            if let Some(d) = sp.duration_ms {
                all_matched_durs.push(d);
                if !sp.is_chained {
                    unchained_matched_durs.push(d);
                }
                sum_matched_dur += d;
            }

            // Harness breakdown
            let hacc = by_harness_acc
                .entry(hkey.clone())
                .or_insert_with(|| HarnessAcc {
                    runs: 0,
                    sessions: HashSet::new(),
                    errors: 0,
                    sandbox_errors: 0,
                    truncated: 0,
                    eff: 0,
                    dur_ms: 0,
                });
            hacc.runs += 1;
            hacc.sessions.insert(sid.clone());
            if is_err {
                hacc.errors += 1;
            }
            if sandbox_kind.is_some() {
                hacc.sandbox_errors += 1;
            }
            if sp.is_truncated {
                hacc.truncated += 1;
            }
            hacc.eff += eff;
            hacc.dur_ms += sp.duration_ms.unwrap_or(0);

            // Per-template stats
            let te = by_tpl
                .entry(sp.cmd_template.clone())
                .or_insert_with(|| TplAcc {
                    category: sp.category.clone(),
                    is_repo_cli: sp.is_repo_cli,
                    runs: 0,
                    errors: 0,
                    truncated: 0,
                    piped: 0,
                    by_harness: BTreeMap::new(),
                    pipes: Vec::new(),
                    toks: Vec::new(),
                    durs: Vec::new(),
                    unchained_durs: Vec::new(),
                    sum_toks: 0,
                    sum_raw_bytes: 0,
                    max_raw_bytes: 0,
                    sum_eff: 0,
                    sum_dur: 0,
                    noises: Vec::new(),
                });
            te.runs += 1;
            *te.by_harness.entry(hkey.clone()).or_insert(0) += 1;
            if is_err {
                te.errors += 1;
            }
            if sp.is_truncated {
                te.truncated += 1;
            }
            if let Some(pf) = &sp.piped_filter {
                te.piped += 1;
                te.pipes.push(pf.clone());
                sum_piped += 1;
            }
            te.toks.push(sp.stdout_tokens);
            te.sum_toks += sp.stdout_tokens;
            te.sum_raw_bytes += rb;
            te.max_raw_bytes = te.max_raw_bytes.max(rb);
            te.sum_eff += eff;
            if let Some(d) = sp.duration_ms {
                te.durs.push(d);
                if !sp.is_chained {
                    te.unchained_durs.push(d);
                }
                te.sum_dur += d;
            }
            if let Some(n) = &sp.noise_kind {
                te.noises.push(n.clone());
            }

            // Pipe-stripping accumulator
            let pacc = by_pipe
                .entry(sp.cmd_template.clone())
                .or_insert_with(|| PipeAcc {
                    piped: 0,
                    total: 0,
                    by_harness: BTreeMap::new(),
                    filters: HashMap::new(),
                });
            pacc.total += 1;
            if let Some(pf) = &sp.piped_filter {
                pacc.piped += 1;
                *pacc.by_harness.entry(hkey.clone()).or_insert(0) += 1;
                *pacc.filters.entry(pf.clone()).or_insert(0) += 1;
            }

            // Help lookups
            if is_help_invocation(sp) {
                sum_help += 1;
                if is_err {
                    sum_broken_help += 1;
                }
                let h = by_help
                    .entry(sp.cmd_template.clone())
                    .or_insert_with(|| HelpAcc {
                        calls: 0,
                        sessions: HashSet::new(),
                        broken: 0,
                        tokens: 0,
                        by_harness: BTreeMap::new(),
                    });
                h.calls += 1;
                h.sessions.insert(sid.clone());
                if is_err {
                    h.broken += 1;
                }
                h.tokens += sp.stdout_tokens;
                *h.by_harness.entry(hkey.clone()).or_insert(0) += 1;
            }

            // Error clusters + sandbox friction + retry thrash
            if is_err {
                let code = sp.exit_code.unwrap_or(1);
                let cleaned_err = sp
                    .stderr_preview
                    .as_deref()
                    .map(clean_error_preview)
                    .unwrap_or_default();
                let ee = by_err
                    .entry(sp.cmd_template.clone())
                    .or_insert_with(|| ErrAcc {
                        category: sp.category.clone(),
                        count: 0,
                        sessions: HashSet::new(),
                        by_harness: BTreeMap::new(),
                        codes: HashSet::new(),
                        sample_cmd: truncate(&sp.raw_redacted, 120),
                        stderr: truncate(&cleaned_err, 180),
                    });
                ee.count += 1;
                ee.sessions.insert(sid.clone());
                *ee.by_harness.entry(hkey.clone()).or_insert(0) += 1;
                ee.codes.insert(code);
                if ee.stderr.is_empty() && !cleaned_err.is_empty() {
                    ee.stderr = truncate(&cleaned_err, 180);
                }

                if let Some(sk) = sandbox_kind {
                    let retried_ok = list
                        .iter()
                        .skip(i + 1)
                        .take(3)
                        .any(|nx| nx.cmd_bin == sp.cmd_bin && nx.exit_code == Some(0));
                    let sa = by_sandbox
                        .entry(sk.to_string())
                        .or_insert_with(|| SandboxAcc {
                            errors: 0,
                            sessions: HashSet::new(),
                            retried_ok: 0,
                            by_harness: BTreeMap::new(),
                            tpls: HashMap::new(),
                            sample_stderr: truncate(&cleaned_err, 160),
                        });
                    sa.errors += 1;
                    sa.sessions.insert(sid.clone());
                    if retried_ok {
                        sa.retried_ok += 1;
                    }
                    *sa.by_harness.entry(hkey.clone()).or_insert(0) += 1;
                    *sa.tpls.entry(sp.cmd_template.clone()).or_insert(0) += 1;
                    if sa.sample_stderr.is_empty() && !cleaned_err.is_empty() {
                        sa.sample_stderr = truncate(&cleaned_err, 160);
                    }
                }

                // Retry / flag thrash: failed call followed within 2 turns by a succeeding call on the same tool
                for cand in list.iter().skip(i + 1).take(3) {
                    if cand.turn_idx - sp.turn_idx > 2 {
                        break;
                    }
                    if matches_command(&cand.cmd_bin, &cand.cmd_template, tool_query)
                        && cand.exit_code == Some(0)
                    {
                        let rkey = format!("{} => {}", sp.cmd_template, cand.cmd_template);
                        let ra = by_retry.entry(rkey).or_insert_with(|| RetryAcc {
                            from: sp.cmd_template.clone(),
                            to: cand.cmd_template.clone(),
                            count: 0,
                            sessions: HashSet::new(),
                            by_harness: BTreeMap::new(),
                            sample_stderr: truncate(&cleaned_err, 140),
                        });
                        ra.count += 1;
                        ra.sessions.insert(sid.clone());
                        *ra.by_harness.entry(hkey.clone()).or_insert(0) += 1;
                        if ra.sample_stderr.is_empty() && !cleaned_err.is_empty() {
                            ra.sample_stderr = truncate(&cleaned_err, 140);
                        }
                        break;
                    }
                }
            }

            // Post-command rebound: followed immediately by exploration/fallback outside this tool
            if let Some(nx) = list.get(i + 1).copied()
                && !matches_command(&nx.cmd_bin, &nx.cmd_template, tool_query)
                && !is_normal_vcs_workflow_cmd(&nx.cmd_template)
                && (nx.category == "exploration" || nx.category == "vcs_ci")
                && nx.turn_idx - sp.turn_idx <= 1
                && nx.started_at.saturating_sub(sp.started_at) <= 60_000
                && (sp.is_repo_cli || sp.category != "exploration")
            {
                sum_rebounds += 1;
                let rb = by_rebound
                    .entry(sp.cmd_template.clone())
                    .or_insert_with(|| ReboundAcc {
                        rebounds: 0,
                        sessions: HashSet::new(),
                        by_harness: BTreeMap::new(),
                        followups: HashMap::new(),
                    });
                rb.rebounds += 1;
                rb.sessions.insert(sid.clone());
                *rb.by_harness.entry(hkey.clone()).or_insert(0) += 1;
                *rb.followups.entry(nx.cmd_template.clone()).or_insert(0) += 1;
            }
        }

        // Session-level polling & repeat-burst analysis for every matched template in this session.
        for (tpl, idxs) in tpl_indices {
            let cnt = idxs.len();
            if cnt < 2 {
                continue;
            }
            let first_sp = list[idxs[0]];
            let is_poll = idxs.iter().any(|&idx| has_polling_hint(list[idx]));
            let max_consec = max_consecutive_streak(list, &idxs);
            let err_calls = idxs
                .iter()
                .filter(|&&idx| list[idx].exit_code.is_some_and(|c| c != 0))
                .count();

            let is_retry_burst = err_calls * 5 >= cnt * 2;
            let qualifies_poll =
                !is_retry_burst && is_poll && (cnt >= 3 || (tpl.starts_with("sleep") && cnt >= 2));
            let qualifies_repeat =
                !qualifies_poll && (cnt >= 4 || max_consec >= 3 || (err_calls >= 2 && cnt >= 3));
            if !qualifies_poll && !qualifies_repeat {
                continue;
            }

            let shape = classify_session_poll_shape(list, &idxs);
            let sess_ms: i64 = idxs.iter().filter_map(|&idx| list[idx].duration_ms).sum();
            let sess_eff: i64 = idxs
                .iter()
                .map(|&idx| {
                    let s = list[idx];
                    let total_t = s
                        .session_id
                        .as_deref()
                        .map(|id| {
                            *sess_turns
                                .entry(id.to_string())
                                .or_insert(s.turn_idx.max(1))
                        })
                        .unwrap_or(s.turn_idx.max(1));
                    effective_context_tokens(s.stdout_tokens, s.turn_idx, total_t)
                })
                .sum();
            let hkey = harness_key(first_sp.agent_kind.as_deref());

            let short_sid = short_session_label(sid);
            let first_turn = list[idxs[0]].turn_idx;
            let last_turn = list[*idxs.last().unwrap()].turn_idx;
            let trace = format!(
                "{short_sid}: {cnt}x (streak {max_consec}, t{first_turn}..t{last_turn}, {} wait{})",
                format_duration_human(sess_ms as f64 / 1000.0),
                if err_calls > 0 {
                    format!(", {err_calls} err")
                } else {
                    String::new()
                }
            );

            let (target_map, pkind) = if qualifies_poll {
                polling_session_set.insert(sid.clone());
                (&mut poll_aggs, "polling".to_string())
            } else {
                (&mut repeat_aggs, "repeat_loop".to_string())
            };

            let agg = target_map
                .entry(tpl.to_string())
                .or_insert_with(|| PollAgg {
                    pattern_kind: pkind,
                    sessions: 0,
                    total_calls: 0,
                    max_in_session: 0,
                    max_consecutive: 0,
                    error_calls: 0,
                    total_ms: 0,
                    total_eff: 0,
                    by_harness: BTreeMap::new(),
                    shape_counts: BTreeMap::new(),
                    best_session_calls: 0,
                    sample_trace: String::new(),
                });
            agg.sessions += 1;
            agg.total_calls += cnt;
            agg.max_in_session = agg.max_in_session.max(cnt);
            agg.max_consecutive = agg.max_consecutive.max(max_consec);
            agg.error_calls += err_calls;
            agg.total_ms += sess_ms;
            agg.total_eff += sess_eff;
            *agg.by_harness.entry(hkey).or_insert(0) += cnt;
            *agg.shape_counts.entry(shape.to_string()).or_insert(0) += 1;
            if cnt > agg.best_session_calls {
                agg.best_session_calls = cnt;
                agg.sample_trace = trace;
            }
        }
    }

    // Non-shell / MCP tool calls matching the query.
    struct NonShellAcc {
        is_mcp: bool,
        calls: usize,
        sessions: HashSet<String>,
        errors: usize,
        truncated: usize,
        total_toks: i64,
        total_bytes: i64,
        durs: Vec<i64>,
        sum_dur: i64,
        by_harness: BTreeMap<String, usize>,
        sample_error: Option<String>,
        per_session_indices: HashMap<String, Vec<usize>>,
    }
    let mut non_shell_map: HashMap<String, NonShellAcc> = HashMap::new();
    let mut matched_tool_calls = 0usize;
    let mut tool_calls_by_session_seq: HashMap<String, usize> = HashMap::new();

    for tc in &all_tool_calls {
        let seq = tool_calls_by_session_seq
            .entry(tc.session_id.clone())
            .or_insert(0);
        let cur_idx = *seq;
        *seq += 1;

        if !matches_tool_call(&tc.tool_name, tool_query) {
            continue;
        }
        matched_tool_calls += 1;
        matched_sessions.insert(tc.session_id.clone());
        let hkey = harness_key(Some(&tc.agent_kind));

        let acc = non_shell_map
            .entry(tc.tool_name.clone())
            .or_insert_with(|| NonShellAcc {
                is_mcp: tc.is_mcp,
                calls: 0,
                sessions: HashSet::new(),
                errors: 0,
                truncated: 0,
                total_toks: 0,
                total_bytes: 0,
                durs: Vec::new(),
                sum_dur: 0,
                by_harness: BTreeMap::new(),
                sample_error: None,
                per_session_indices: HashMap::new(),
            });
        acc.calls += 1;
        acc.sessions.insert(tc.session_id.clone());
        if tc.is_error {
            acc.errors += 1;
            if acc.sample_error.is_none()
                && let Some(ep) = &tc.error_preview
            {
                let cleaned = clean_error_preview(ep);
                if !cleaned.is_empty() {
                    acc.sample_error = Some(truncate(&cleaned, 150));
                }
            }
        }
        if tc.is_truncated {
            acc.truncated += 1;
        }
        acc.total_toks += tc.output_tokens;
        acc.total_bytes += tc.output_bytes;
        if let Some(d) = tc.duration_ms {
            acc.durs.push(d);
            acc.sum_dur += d;
        }
        *acc.by_harness.entry(hkey).or_insert(0) += 1;
        acc.per_session_indices
            .entry(tc.session_id.clone())
            .or_default()
            .push(cur_idx);
    }

    let mut non_shell_tools: Vec<ToolCallSummary> = non_shell_map
        .into_iter()
        .map(|(name, a)| {
            let mut max_in_session = 0usize;
            let mut max_consecutive = 0usize;
            let mut burst_sessions = 0usize;
            for idxs in a.per_session_indices.values() {
                max_in_session = max_in_session.max(idxs.len());
                let mut cur = 1usize;
                let mut best = 1usize;
                for w in idxs.windows(2) {
                    if w[1].saturating_sub(w[0]) <= 2 {
                        cur += 1;
                        best = best.max(cur);
                    } else {
                        cur = 1;
                    }
                }
                max_consecutive = max_consecutive.max(best);
                if idxs.len() >= 4 || best >= 3 {
                    burst_sessions += 1;
                }
            }
            let hs = format_harness_breakdown(&a.by_harness);
            ToolCallSummary {
                tool_name: name,
                is_mcp: a.is_mcp,
                calls: a.calls,
                sessions: a.sessions.len(),
                error_count: a.errors,
                error_rate: round3(a.errors as f64 / a.calls.max(1) as f64),
                truncated_count: a.truncated,
                total_output_tokens: a.total_toks,
                avg_output_bytes: a.total_bytes / a.calls.max(1) as i64,
                total_wait_s: round1(a.sum_dur as f64 / 1000.0),
                p50_wait_s: round1(percentile_i64(&a.durs, 50.0) as f64 / 1000.0),
                max_in_session,
                max_consecutive,
                burst_sessions,
                by_harness: a.by_harness,
                harness_summary: hs,
                sample_error: a.sample_error,
            }
        })
        .collect();
    non_shell_tools.sort_by(|a, b| {
        b.error_count
            .cmp(&a.error_count)
            .then_with(|| b.total_output_tokens.cmp(&a.total_output_tokens))
            .then_with(|| b.calls.cmp(&a.calls))
    });
    non_shell_tools.truncate(limit);

    // Build CommandStat list for ranking by time and by tokens/bloat.
    let all_cmd_stats: Vec<CommandStat> = by_tpl
        .into_iter()
        .map(|(tpl, g)| {
            let hs = format_harness_breakdown(&g.by_harness);
            let dur_samples = if !g.unchained_durs.is_empty() {
                &g.unchained_durs
            } else {
                &g.durs
            };
            CommandStat {
                cmd_template: tpl,
                category: g.category,
                is_repo_cli: g.is_repo_cli,
                runs: g.runs,
                error_count: g.errors,
                error_rate: round3(g.errors as f64 / g.runs.max(1) as f64),
                truncated_count: g.truncated,
                truncated_rate: round3(g.truncated as f64 / g.runs.max(1) as f64),
                max_raw_stdout_bytes: g.max_raw_bytes,
                total_raw_stdout_bytes: g.sum_raw_bytes,
                piped_count: g.piped,
                top_pipe_filter: mode_str(&g.pipes),
                p50_stdout_tokens: percentile_i64(&g.toks, 50.0),
                total_stdout_tokens: g.sum_toks,
                effective_tokens: g.sum_eff,
                p50_wait_s: round1(percentile_i64(dur_samples, 50.0) as f64 / 1000.0),
                p95_wait_s: if dur_samples.len() >= 5 {
                    Some(round1(percentile_i64(dur_samples, 95.0) as f64 / 1000.0))
                } else {
                    None
                },
                p99_wait_s: if dur_samples.len() >= 10 {
                    Some(round1(percentile_i64(dur_samples, 99.0) as f64 / 1000.0))
                } else {
                    None
                },
                total_wait_s: round1(g.sum_dur as f64 / 1000.0),
                dominant_noise: mode_str(&g.noises),
                by_harness: g.by_harness,
                harness_summary: hs,
            }
        })
        .collect();

    let distinct_templates = all_cmd_stats.len();
    let tpl_totals: HashMap<String, usize> = all_cmd_stats
        .iter()
        .map(|c| (c.cmd_template.clone(), c.runs))
        .collect();

    let mut slowest: Vec<CommandStat> = all_cmd_stats
        .iter()
        .filter(|c| c.total_wait_s > 0.0)
        .cloned()
        .collect();
    slowest.sort_by(|a, b| {
        b.total_wait_s
            .total_cmp(&a.total_wait_s)
            .then_with(|| b.p50_wait_s.total_cmp(&a.p50_wait_s))
            .then_with(|| b.runs.cmp(&a.runs))
    });
    slowest.truncate(limit);

    let mut top_tokens: Vec<CommandStat> = all_cmd_stats
        .iter()
        .filter(|c| {
            c.effective_tokens > 0 || c.truncated_count > 0 || c.max_raw_stdout_bytes >= 4096
        })
        .cloned()
        .collect();
    top_tokens.sort_by(|a, b| {
        b.effective_tokens
            .cmp(&a.effective_tokens)
            .then_with(|| b.total_raw_stdout_bytes.cmp(&a.total_raw_stdout_bytes))
            .then_with(|| b.truncated_count.cmp(&a.truncated_count))
    });
    top_tokens.truncate(limit);

    let mut top_errors: Vec<ErrorCluster> = by_err
        .into_iter()
        .map(|(tpl, e)| {
            let total_runs = *tpl_totals.get(&tpl).unwrap_or(&e.count);
            let mut codes: Vec<i64> = e.codes.into_iter().collect();
            codes.sort_unstable();
            let hs = format_harness_breakdown(&e.by_harness);
            ErrorCluster {
                cmd_template: tpl,
                category: e.category,
                error_count: e.count,
                total_runs,
                error_rate: round3(e.count as f64 / total_runs.max(1) as f64),
                sessions: e.sessions.len(),
                exit_codes: codes,
                by_harness: e.by_harness,
                harness_summary: hs,
                sample_cmd: e.sample_cmd,
                stderr_preview: e.stderr,
            }
        })
        .collect();
    top_errors.sort_by(|a, b| {
        b.error_count
            .cmp(&a.error_count)
            .then_with(|| b.error_rate.total_cmp(&a.error_rate))
    });
    top_errors.truncate(limit);

    let mut sandbox_friction: Vec<ToolSandboxCluster> = by_sandbox
        .into_iter()
        .map(|(kind, sa)| {
            let mut tpls: Vec<(String, usize)> = sa.tpls.into_iter().collect();
            tpls.sort_by_key(|(_, c)| std::cmp::Reverse(*c));
            let hs = format_harness_breakdown(&sa.by_harness);
            ToolSandboxCluster {
                kind,
                errors: sa.errors,
                sessions: sa.sessions.len(),
                retried_ok: sa.retried_ok,
                retry_ok_rate: round3(sa.retried_ok as f64 / sa.errors.max(1) as f64),
                by_harness: sa.by_harness,
                harness_summary: hs,
                top_templates: tpls
                    .into_iter()
                    .take(4)
                    .map(|(t, c)| format!("{t} ({c}x)"))
                    .collect(),
                sample_stderr: sa.sample_stderr,
            }
        })
        .collect();
    sandbox_friction.sort_by_key(|s| std::cmp::Reverse(s.errors));

    let retry_thrash_count: usize = by_retry.values().map(|r| r.count).sum();
    let mut retry_thrash: Vec<ToolRetryPair> = by_retry
        .into_iter()
        .filter(|(_, r)| r.count >= 2)
        .map(|(_, r)| {
            let hs = format_harness_breakdown(&r.by_harness);
            ToolRetryPair {
                from_template: r.from,
                to_template: r.to,
                count: r.count,
                sessions: r.sessions.len(),
                by_harness: r.by_harness,
                harness_summary: hs,
                sample_stderr: r.sample_stderr,
            }
        })
        .collect();
    retry_thrash.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| b.sessions.cmp(&a.sessions))
    });
    retry_thrash.truncate(limit);

    let finalize_poll_list = |map: HashMap<String, PollAgg>| -> Vec<ToolPollingPattern> {
        let mut out: Vec<ToolPollingPattern> = map
            .into_iter()
            .map(|(tpl, a)| {
                let dominant_shape = a
                    .shape_counts
                    .iter()
                    .max_by_key(|(_, c)| *c)
                    .map(|(k, _)| k.clone())
                    .unwrap_or_else(|| "repeat_check".to_string());
                let pattern_kind = if a.pattern_kind == "polling" {
                    "polling".to_string()
                } else if a.error_calls * 5 >= a.total_calls * 2 {
                    "retry_burst".to_string()
                } else {
                    "repeat_loop".to_string()
                };
                let (shape_label, suggestion) =
                    shape_label_and_suggestion(&dominant_shape, &tpl, &pattern_kind);
                let hs = format_harness_breakdown(&a.by_harness);
                ToolPollingPattern {
                    cmd_template: tpl,
                    pattern_kind,
                    dominant_shape,
                    shape_label: shape_label.to_string(),
                    shape_counts: a.shape_counts,
                    sessions: a.sessions,
                    total_calls: a.total_calls,
                    avg_calls_per_session: round1(a.total_calls as f64 / a.sessions.max(1) as f64),
                    max_in_session: a.max_in_session,
                    max_consecutive: a.max_consecutive,
                    error_calls: a.error_calls,
                    total_wait_s: round1(a.total_ms as f64 / 1000.0),
                    effective_tokens: a.total_eff,
                    by_harness: a.by_harness,
                    harness_summary: hs,
                    sample_trace: a.sample_trace,
                    suggestion,
                }
            })
            .collect();
        out.sort_by(|a, b| {
            let score_a = a.total_calls as f64 * 10.0 + a.total_wait_s;
            let score_b = b.total_calls as f64 * 10.0 + b.total_wait_s;
            score_b
                .total_cmp(&score_a)
                .then_with(|| b.sessions.cmp(&a.sessions))
        });
        out.truncate(limit);
        out
    };

    let polling_calls: usize = poll_aggs.values().map(|a| a.total_calls).sum();
    let polling_wait_ms: i64 = poll_aggs.values().map(|a| a.total_ms).sum();
    let polling_patterns = finalize_poll_list(poll_aggs);
    let repeat_patterns = finalize_poll_list(repeat_aggs);

    let mut pipe_stripping: Vec<PipeStripStat> = by_pipe
        .into_iter()
        .filter(|(_, p)| p.piped >= 2 || (p.piped >= 1 && p.piped * 4 >= p.total))
        .map(|(tpl, p)| {
            let mut fs: Vec<(String, usize)> = p.filters.into_iter().collect();
            fs.sort_by_key(|(_, c)| std::cmp::Reverse(*c));
            let hs = format_harness_breakdown(&p.by_harness);
            PipeStripStat {
                cmd_template: tpl,
                piped_calls: p.piped,
                total_runs: p.total,
                pipe_rate: round3(p.piped as f64 / p.total.max(1) as f64),
                by_harness: p.by_harness,
                harness_summary: hs,
                top_filters: fs
                    .into_iter()
                    .take(4)
                    .map(|(f, c)| format!("{f} ({c}x)"))
                    .collect(),
            }
        })
        .collect();
    pipe_stripping.sort_by_key(|p| std::cmp::Reverse(p.piped_calls));
    pipe_stripping.truncate(limit);

    let mut help_lookups: Vec<HelpUsage> = by_help
        .into_iter()
        .map(|(tpl, h)| {
            let hs = format_harness_breakdown(&h.by_harness);
            HelpUsage {
                cmd_template: tpl,
                calls: h.calls,
                sessions: h.sessions.len(),
                broken_calls: h.broken,
                stdout_tokens: h.tokens,
                by_harness: h.by_harness,
                harness_summary: hs,
            }
        })
        .collect();
    help_lookups.sort_by(|a, b| {
        b.broken_calls
            .cmp(&a.broken_calls)
            .then_with(|| b.calls.cmp(&a.calls))
    });
    help_lookups.truncate(limit);

    let mut rebounds: Vec<ToolReboundStat> = by_rebound
        .into_iter()
        .filter(|(_, r)| r.rebounds >= 2)
        .map(|(tpl, r)| {
            let mut fs: Vec<(String, usize)> = r.followups.into_iter().collect();
            fs.sort_by_key(|(_, c)| std::cmp::Reverse(*c));
            let hs = format_harness_breakdown(&r.by_harness);
            ToolReboundStat {
                cmd_template: tpl,
                rebounds: r.rebounds,
                sessions: r.sessions.len(),
                by_harness: r.by_harness,
                harness_summary: hs,
                top_followups: fs
                    .into_iter()
                    .take(3)
                    .map(|(f, c)| format!("{f} ({c}x)"))
                    .collect(),
            }
        })
        .collect();
    rebounds.sort_by_key(|r| std::cmp::Reverse(r.rebounds));
    rebounds.truncate(limit);

    let mut by_harness: Vec<ToolHarnessBreakdown> = by_harness_acc
        .into_iter()
        .map(|(harness, a)| ToolHarnessBreakdown {
            harness,
            runs: a.runs,
            sessions: a.sessions.len(),
            error_count: a.errors,
            error_rate: round3(a.errors as f64 / a.runs.max(1) as f64),
            sandbox_errors: a.sandbox_errors,
            truncated_count: a.truncated,
            effective_tokens: a.eff,
            total_wait_s: round1(a.dur_ms as f64 / 1000.0),
        })
        .collect();
    by_harness.sort_by_key(|h| std::cmp::Reverse(h.runs));

    let dur_samples = if !unchained_matched_durs.is_empty() {
        &unchained_matched_durs
    } else {
        &all_matched_durs
    };
    let harness_summary = format_harness_breakdown(&summary_by_harness);
    let summary = ToolSummary {
        matched_command_runs: matched_runs,
        matched_tool_calls,
        sessions: matched_sessions.len(),
        total_scope_command_runs: total_scope_runs,
        run_share: round3(matched_runs as f64 / total_scope_runs.max(1) as f64),
        distinct_templates,
        total_wait_s: round1(sum_matched_dur as f64 / 1000.0),
        wait_share: round3(sum_matched_dur as f64 / total_scope_wait_ms.max(1) as f64),
        p50_wait_s: round1(percentile_i64(dur_samples, 50.0) as f64 / 1000.0),
        p95_wait_s: if dur_samples.len() >= 5 {
            Some(round1(percentile_i64(dur_samples, 95.0) as f64 / 1000.0))
        } else {
            None
        },
        total_stdout_tokens: sum_matched_toks,
        effective_tokens: sum_matched_eff,
        effective_token_share: round3(sum_matched_eff as f64 / total_scope_eff.max(1) as f64),
        total_raw_stdout_bytes: sum_matched_raw_bytes,
        max_raw_stdout_bytes: max_matched_raw_bytes,
        truncated_count: sum_truncated,
        truncated_rate: round3(sum_truncated as f64 / matched_runs.max(1) as f64),
        error_count: sum_errors,
        error_rate: round3(sum_errors as f64 / matched_runs.max(1) as f64),
        sandbox_error_count: sum_sandbox_errors,
        retry_thrash_count,
        piped_count: sum_piped,
        piped_rate: round3(sum_piped as f64 / matched_runs.max(1) as f64),
        help_calls: sum_help,
        broken_help_calls: sum_broken_help,
        rebound_count: sum_rebounds,
        polling_sessions: polling_session_set.len(),
        polling_calls,
        polling_wait_s: round1(polling_wait_ms as f64 / 1000.0),
        by_harness: summary_by_harness,
        harness_summary,
    };

    // Build concise top-of-report highlights.
    let mut highlights: Vec<String> = Vec::new();
    if let Some(s) = slowest.first() {
        highlights.push(format!(
            "Time sink: `{}` — {} total wait across {} runs (p50 {:.1}s{})",
            s.cmd_template,
            format_duration_human(s.total_wait_s),
            s.runs,
            s.p50_wait_s,
            s.p95_wait_s
                .map(|p| format!(", p95 {p:.1}s"))
                .unwrap_or_default()
        ));
    }
    if let Some(t) = top_tokens.first() {
        let trunc_note = if t.truncated_count > 0 {
            format!(
                ", {} truncated ({:.0}%, max {})",
                t.truncated_count,
                t.truncated_rate * 100.0,
                format_bytes(t.max_raw_stdout_bytes)
            )
        } else {
            String::new()
        };
        highlights.push(format!(
            "Token sink: `{}` — {} effective tokens ({} stdout across {} runs{trunc_note})",
            t.cmd_template,
            format_compact(t.effective_tokens),
            format_compact(t.total_stdout_tokens),
            t.runs
        ));
    }
    if let Some(e) = top_errors.first() {
        highlights.push(format!(
            "Top failure: `{}` — {}/{} errors ({:.0}%) across {} session(s){}",
            e.cmd_template,
            e.error_count,
            e.total_runs,
            e.error_rate * 100.0,
            e.sessions,
            if e.stderr_preview.is_empty() {
                String::new()
            } else {
                format!(": `{}`", truncate(&e.stderr_preview, 90))
            }
        ));
    }
    if let Some(sb) = sandbox_friction.first() {
        highlights.push(format!(
            "Sandbox friction: {} — {} errors across {} session(s) ({:.0}% retried ok; {})",
            sb.kind,
            sb.errors,
            sb.sessions,
            sb.retry_ok_rate * 100.0,
            sb.harness_summary
        ));
    }
    if let Some(p) = polling_patterns.first() {
        highlights.push(format!(
            "Polling loop: `{}` — {} calls across {} session(s) (avg {:.1}x, max {}x, {}, shape: {})",
            p.cmd_template,
            p.total_calls,
            p.sessions,
            p.avg_calls_per_session,
            p.max_in_session,
            format_duration_human(p.total_wait_s),
            p.shape_label
        ));
    } else if let Some(r) = repeat_patterns.first() {
        highlights.push(format!(
            "Repeat burst: `{}` — {} calls across {} session(s) (max {}x/session, streak {}, {})",
            r.cmd_template,
            r.total_calls,
            r.sessions,
            r.max_in_session,
            r.max_consecutive,
            r.shape_label
        ));
    }
    if by_harness.len() >= 2 {
        let eligible: Vec<&ToolHarnessBreakdown> =
            by_harness.iter().filter(|h| h.runs >= 10).collect();
        if let (Some(worst), Some(best)) = (
            eligible
                .iter()
                .max_by(|a, b| a.error_rate.total_cmp(&b.error_rate)),
            eligible
                .iter()
                .min_by(|a, b| a.error_rate.total_cmp(&b.error_rate)),
        ) && worst.error_rate >= 0.08
            && worst.error_rate >= best.error_rate * 2.0
        {
            highlights.push(format!(
                "Harness gap: {} has {:.0}% error rate ({}/{}) vs {} {:.0}% ({}/{})",
                worst.harness,
                worst.error_rate * 100.0,
                worst.error_count,
                worst.runs,
                best.harness,
                best.error_rate * 100.0,
                best.error_count,
                best.runs
            ));
        }
    }
    if matched_runs == 0
        && let Some(nt) = non_shell_tools.first()
    {
        highlights.push(format!(
            "Top tool call: `{}` — {} calls, {} errors ({:.0}%), {} output tokens, {} burst session(s)",
            nt.tool_name,
            nt.calls,
            nt.error_count,
            nt.error_rate * 100.0,
            format_compact(nt.total_output_tokens),
            nt.burst_sessions
        ));
    }

    // If nothing matched, list top available CLI binaries & tools in scope to guide the user.
    let mut available_tools = Vec::new();
    if matched_runs == 0 && matched_tool_calls == 0 {
        let mut bin_counts: HashMap<String, usize> = HashMap::new();
        for sp in &all_spans {
            *bin_counts.entry(sp.cmd_bin.clone()).or_insert(0) += 1;
        }
        let mut bins: Vec<(String, usize)> = bin_counts.into_iter().collect();
        bins.sort_by_key(|(_, c)| std::cmp::Reverse(*c));
        for (name, runs) in bins.into_iter().take(12) {
            available_tools.push(AvailableToolHint {
                name,
                kind: "cli".to_string(),
                runs,
            });
        }
        let mut tc_counts: HashMap<(String, bool), usize> = HashMap::new();
        for tc in &all_tool_calls {
            *tc_counts
                .entry((tc.tool_name.clone(), tc.is_mcp))
                .or_insert(0) += 1;
        }
        let mut tcs: Vec<((String, bool), usize)> = tc_counts.into_iter().collect();
        tcs.sort_by_key(|(_, c)| std::cmp::Reverse(*c));
        for ((name, is_mcp), runs) in tcs.into_iter().take(8) {
            available_tools.push(AvailableToolHint {
                name,
                kind: if is_mcp { "mcp" } else { "tool" }.to_string(),
                runs,
            });
        }
    }

    Ok(ToolReport {
        tool: tool_query.trim().to_string(),
        scope,
        repo_id: repo_id.map(str::to_string),
        window: range.label.clone(),
        generated_at: Utc::now().to_rfc3339(),
        summary,
        highlights,
        by_harness,
        slowest,
        top_tokens,
        top_errors,
        sandbox_friction,
        retry_thrash,
        polling_patterns,
        repeat_patterns,
        pipe_stripping,
        help_lookups,
        rebounds,
        non_shell_tools,
        available_tools,
    })
}

fn format_bytes(bytes: i64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

pub fn format_tool_report(rep: &ToolReport, format: &str) -> String {
    if format == "json" {
        return serde_json::to_string_pretty(rep).unwrap_or_default();
    }
    if format == "llm" {
        return format_tool_report_llm(rep);
    }

    let s = &rep.summary;
    let mut lines = vec![format!(
        "# Tool Report: `{}` — `{}` ({})",
        rep.tool, rep.scope, rep.window
    )];

    if s.matched_command_runs == 0 && s.matched_tool_calls == 0 {
        lines.push(String::new());
        lines.push(format!(
            "No commands or tool calls matching `{}` in `{}` ({}).",
            rep.tool, rep.scope, rep.window
        ));
        if !rep.available_tools.is_empty() {
            lines.push(String::new());
            lines.push("Top tools observed in this scope:".to_string());
            for h in &rep.available_tools {
                lines.push(format!("- `{}` ({}, {} runs)", h.name, h.kind, h.runs));
            }
        }
        return lines.join("\n");
    }

    // Summary line
    lines.push(String::new());
    if s.matched_command_runs > 0 {
        let p_wait = match s.p95_wait_s {
            Some(p95) => format!("p50 {:.1}s / p95 {p95:.1}s", s.p50_wait_s),
            None => format!("p50 {:.1}s", s.p50_wait_s),
        };
        lines.push(format!(
            "**{} runs** ({:.1}% of {} shell cmds) across **{} sessions** · **{} templates** · harnesses: {}",
            s.matched_command_runs,
            s.run_share * 100.0,
            s.total_scope_command_runs,
            s.sessions,
            s.distinct_templates,
            s.harness_summary
        ));
        lines.push(format!(
            "**Time:** {} ({:.1}% of shell wait, {p_wait}) · **Tokens:** {} eff ({:.1}% of shell eff), {} stdout, {} truncated ({:.1}%, max {})",
            format_duration_human(s.total_wait_s),
            s.wait_share * 100.0,
            format_compact(s.effective_tokens),
            s.effective_token_share * 100.0,
            format_compact(s.total_stdout_tokens),
            s.truncated_count,
            s.truncated_rate * 100.0,
            format_bytes(s.max_raw_stdout_bytes),
        ));
        lines.push(format!(
            "**Reliability & Ergonomics:** {} errors ({:.1}%{}) · {} retry-thrash · {} piped ({:.1}%) · {} `--help` ({} broken) · {} rebounds · {} polling calls ({} sess, {})",
            s.error_count,
            s.error_rate * 100.0,
            if s.sandbox_error_count > 0 {
                format!(", {} sandbox", s.sandbox_error_count)
            } else {
                String::new()
            },
            s.retry_thrash_count,
            s.piped_count,
            s.piped_rate * 100.0,
            s.help_calls,
            s.broken_help_calls,
            s.rebound_count,
            s.polling_calls,
            s.polling_sessions,
            format_duration_human(s.polling_wait_s),
        ));
    } else {
        lines.push(format!(
            "**{} non-shell/MCP tool calls** across **{} sessions**",
            s.matched_tool_calls, s.sessions
        ));
    }

    if !rep.highlights.is_empty() {
        lines.push(String::new());
        lines.push("## Problematic Highlights".to_string());
        lines.push(String::new());
        for h in &rep.highlights {
            lines.push(format!("- {h}"));
        }
    }

    if rep.by_harness.len() >= 2 {
        lines.push(String::new());
        lines.push("## By Harness".to_string());
        lines.push(String::new());
        lines.push(
            "| Harness | Runs | Sess | Errs | Err% | Sandbox | Trunc | Eff Toks | Total Wait |"
                .to_string(),
        );
        lines.push("| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |".to_string());
        for h in &rep.by_harness {
            lines.push(format!(
                "| {} | {} | {} | {} | {:.0}% | {} | {} | {} | {} |",
                h.harness,
                h.runs,
                h.sessions,
                h.error_count,
                h.error_rate * 100.0,
                h.sandbox_errors,
                h.truncated_count,
                format_compact(h.effective_tokens),
                format_duration_human(h.total_wait_s)
            ));
        }
    }

    if !rep.slowest.is_empty() {
        lines.push(String::new());
        lines.push(format!(
            "## Top Commands by Time (top {})",
            rep.slowest.len()
        ));
        lines.push(String::new());
        lines.push(
            "| Command Template | Runs | Total Wait | p50/p95 | Err% | Eff Toks | Harnesses |"
                .to_string(),
        );
        lines.push("| :--- | ---: | ---: | :---: | ---: | ---: | :--- |".to_string());
        for c in &rep.slowest {
            let p_wait = match c.p95_wait_s {
                Some(p95) => format!("{:.1}s/{p95:.1}s", c.p50_wait_s),
                None => format!("{:.1}s/-", c.p50_wait_s),
            };
            lines.push(format!(
                "| `{}` | {} | {} | {} | {:.0}% | {} | {} |",
                c.cmd_template,
                c.runs,
                format_duration_human(c.total_wait_s),
                p_wait,
                c.error_rate * 100.0,
                format_compact(c.effective_tokens),
                c.harness_summary
            ));
        }
    }

    if !rep.top_tokens.is_empty() {
        lines.push(String::new());
        lines.push(format!(
            "## Top Commands by Tokens & Output Bloat (top {})",
            rep.top_tokens.len()
        ));
        lines.push(String::new());
        lines.push("| Command Template | Runs | Eff Toks | Out Toks | p50 Out | Trunc | Max Raw | Piped | Noise |".to_string());
        lines.push("| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |".to_string());
        for c in &rep.top_tokens {
            let trunc = if c.truncated_count > 0 {
                format!("{} ({:.0}%)", c.truncated_count, c.truncated_rate * 100.0)
            } else {
                "0".to_string()
            };
            lines.push(format!(
                "| `{}` | {} | {} | {} | {} | {} | {} | {} | {} |",
                c.cmd_template,
                c.runs,
                format_compact(c.effective_tokens),
                format_compact(c.total_stdout_tokens),
                format_compact(c.p50_stdout_tokens),
                trunc,
                format_bytes(c.max_raw_stdout_bytes),
                c.piped_count,
                c.dominant_noise.as_deref().unwrap_or("-")
            ));
        }
    }

    if !rep.top_errors.is_empty() {
        lines.push(String::new());
        lines.push(format!(
            "## Top Commands by Errors (top {})",
            rep.top_errors.len()
        ));
        lines.push(String::new());
        lines.push(
            "| Command Template | Errs/Runs | Err% | Sess | Codes | Harnesses | Top Stderr |"
                .to_string(),
        );
        lines.push("| :--- | ---: | ---: | ---: | :--- | :--- | :--- |".to_string());
        for e in &rep.top_errors {
            let codes = e
                .exit_codes
                .iter()
                .map(i64::to_string)
                .collect::<Vec<_>>()
                .join(",");
            lines.push(format!(
                "| `{}` | {}/{} | {:.0}% | {} | {} | {} | `{}` |",
                e.cmd_template,
                e.error_count,
                e.total_runs,
                e.error_rate * 100.0,
                e.sessions,
                codes,
                e.harness_summary,
                e.stderr_preview.replace('|', "/")
            ));
        }
    }

    if !rep.sandbox_friction.is_empty() {
        lines.push(String::new());
        lines.push("## Sandbox & Environment Friction".to_string());
        lines.push(String::new());
        lines.push("| Friction Kind | Errs | Sess | Retried OK | Harnesses | Top Commands | Sample Stderr |".to_string());
        lines.push("| :--- | ---: | ---: | ---: | :--- | :--- | :--- |".to_string());
        for sb in &rep.sandbox_friction {
            lines.push(format!(
                "| {} | {} | {} | {:.0}% | {} | {} | `{}` |",
                sb.kind,
                sb.errors,
                sb.sessions,
                sb.retry_ok_rate * 100.0,
                sb.harness_summary,
                sb.top_templates.join(", "),
                sb.sample_stderr.replace('|', "/")
            ));
        }
    }

    if !rep.retry_thrash.is_empty() {
        lines.push(String::new());
        lines.push(format!(
            "## Retry & Flag Thrash (fail → fix within 2 turns, top {})",
            rep.retry_thrash.len()
        ));
        lines.push(String::new());
        lines.push(
            "| Failed Command | Fixed With | Count | Sess | Harnesses | Sample Stderr |"
                .to_string(),
        );
        lines.push("| :--- | :--- | ---: | ---: | :--- | :--- |".to_string());
        for r in &rep.retry_thrash {
            lines.push(format!(
                "| `{}` | `{}` | {} | {} | {} | `{}` |",
                r.from_template,
                r.to_template,
                r.count,
                r.sessions,
                r.harness_summary,
                r.sample_stderr.replace('|', "/")
            ));
        }
    }

    if !rep.polling_patterns.is_empty() || !rep.repeat_patterns.is_empty() {
        lines.push(String::new());
        lines.push("## Polling & Repetition Patterns".to_string());
        if !rep.polling_patterns.is_empty() {
            lines.push(String::new());
            lines.push("### Polling Loops".to_string());
            lines.push(String::new());
            lines.push("| Command Template | Shape | Sess | Calls | Avg/Max | Streak | Wait | Eff Toks | Sample |".to_string());
            lines.push(
                "| :--- | :--- | ---: | ---: | :---: | ---: | ---: | ---: | :--- |".to_string(),
            );
            for p in &rep.polling_patterns {
                lines.push(format!(
                    "| `{}` | {} | {} | {} | {:.1}x/{}x | {} | {} | {} | {} |",
                    p.cmd_template,
                    p.shape_label,
                    p.sessions,
                    p.total_calls,
                    p.avg_calls_per_session,
                    p.max_in_session,
                    p.max_consecutive,
                    format_duration_human(p.total_wait_s),
                    format_compact(p.effective_tokens),
                    p.sample_trace.replace('|', "/")
                ));
            }
        }
        if !rep.repeat_patterns.is_empty() {
            lines.push(String::new());
            lines.push("### Repeat & Retry Bursts (non-polling commands)".to_string());
            lines.push(String::new());
            lines.push("| Command Template | Pattern | Sess | Calls | Avg/Max | Streak | Errs | Wait | Sample |".to_string());
            lines.push(
                "| :--- | :--- | ---: | ---: | :---: | ---: | ---: | ---: | :--- |".to_string(),
            );
            for p in &rep.repeat_patterns {
                lines.push(format!(
                    "| `{}` | {} | {} | {} | {:.1}x/{}x | {} | {} | {} | {} |",
                    p.cmd_template,
                    p.shape_label,
                    p.sessions,
                    p.total_calls,
                    p.avg_calls_per_session,
                    p.max_in_session,
                    p.max_consecutive,
                    p.error_calls,
                    format_duration_human(p.total_wait_s),
                    p.sample_trace.replace('|', "/")
                ));
            }
        }
    }

    if !rep.pipe_stripping.is_empty() || !rep.help_lookups.is_empty() || !rep.rebounds.is_empty() {
        lines.push(String::new());
        lines.push("## CLI Ergonomics (Pipes, `--help`, Rebounds)".to_string());
        if !rep.pipe_stripping.is_empty() {
            lines.push(String::new());
            lines.push("### Output Pipe-Stripping".to_string());
            lines.push(String::new());
            lines.push(
                "| Command Template | Piped/Runs | Pipe% | Top Filters | Dominant Purpose |"
                    .to_string(),
            );
            lines.push("| :--- | ---: | ---: | :--- | :--- |".to_string());
            for p in &rep.pipe_stripping {
                let first_filter = p
                    .top_filters
                    .first()
                    .and_then(|f| f.split_whitespace().next())
                    .unwrap_or("");
                let purpose = pipe_purpose_label(pipe_purpose(first_filter));
                lines.push(format!(
                    "| `{}` | {}/{} | {:.0}% | {} | {} |",
                    p.cmd_template,
                    p.piped_calls,
                    p.total_runs,
                    p.pipe_rate * 100.0,
                    p.top_filters.join(", "),
                    purpose
                ));
            }
        }
        if !rep.help_lookups.is_empty() {
            lines.push(String::new());
            lines.push("### `--help` Lookups".to_string());
            lines.push(String::new());
            lines.push(
                "| Command Template | Calls | Sess | Broken | Out Toks | Harnesses |".to_string(),
            );
            lines.push("| :--- | ---: | ---: | ---: | ---: | :--- |".to_string());
            for h in &rep.help_lookups {
                lines.push(format!(
                    "| `{}` | {} | {} | {} | {} | {} |",
                    h.cmd_template,
                    h.calls,
                    h.sessions,
                    h.broken_calls,
                    format_compact(h.stdout_tokens),
                    h.harness_summary
                ));
            }
        }
        if !rep.rebounds.is_empty() {
            lines.push(String::new());
            lines.push("### Post-Command Rebounds".to_string());
            lines.push(String::new());
            lines.push(
                "| Command Template | Rebounds | Sess | Harnesses | Top Follow-ups |".to_string(),
            );
            lines.push("| :--- | ---: | ---: | :--- | :--- |".to_string());
            for r in &rep.rebounds {
                lines.push(format!(
                    "| `{}` | {} | {} | {} | {} |",
                    r.cmd_template,
                    r.rebounds,
                    r.sessions,
                    r.harness_summary,
                    r.top_followups.join(", ")
                ));
            }
        }
    }

    if !rep.non_shell_tools.is_empty() {
        lines.push(String::new());
        lines.push("## Non-Shell / MCP Tool Calls".to_string());
        lines.push(String::new());
        lines.push("| Tool | MCP | Calls | Sess | Errs | Err% | Trunc | Out Toks | Avg Size | Wait | Max/Sess | Bursts | Sample Error |".to_string());
        lines.push("| :--- | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |".to_string());
        for t in &rep.non_shell_tools {
            lines.push(format!(
                "| `{}` | {} | {} | {} | {} | {:.0}% | {} | {} | {} | {} | {} | {} | {} |",
                t.tool_name,
                if t.is_mcp { "yes" } else { "-" },
                t.calls,
                t.sessions,
                t.error_count,
                t.error_rate * 100.0,
                t.truncated_count,
                format_compact(t.total_output_tokens),
                format_bytes(t.avg_output_bytes),
                format_duration_human(t.total_wait_s),
                t.max_in_session,
                t.burst_sessions,
                t.sample_error
                    .as_deref()
                    .map(|e| format!("`{}`", e.replace('|', "/")))
                    .unwrap_or_else(|| "-".to_string())
            ));
        }
    }

    lines.join("\n")
}

fn format_tool_report_llm(rep: &ToolReport) -> String {
    let s = &rep.summary;
    let mut out = vec![
        format!("tool: {:?}", rep.tool),
        format!("scope: {:?}", rep.scope),
        format!("window: {:?}", rep.window),
        "summary:".to_string(),
        format!("  runs: {}", s.matched_command_runs),
        format!("  tool_calls: {}", s.matched_tool_calls),
        format!("  sessions: {}", s.sessions),
        format!("  run_share_pct: {:.1}", s.run_share * 100.0),
        format!("  total_wait_s: {:.1}", s.total_wait_s),
        format!("  effective_tokens: {}", s.effective_tokens),
        format!("  truncated: {}", s.truncated_count),
        format!("  max_raw_bytes: {}", s.max_raw_stdout_bytes),
        format!("  errors: {} ({:.1}%)", s.error_count, s.error_rate * 100.0),
        format!("  sandbox_errors: {}", s.sandbox_error_count),
        format!(
            "  polling_calls: {} ({} sessions, {:.1}s)",
            s.polling_calls, s.polling_sessions, s.polling_wait_s
        ),
    ];
    if !rep.highlights.is_empty() {
        out.push("highlights:".to_string());
        for h in &rep.highlights {
            out.push(format!("  - {h:?}"));
        }
    }
    if !rep.slowest.is_empty() {
        out.push("slowest:".to_string());
        for c in rep.slowest.iter().take(5) {
            out.push(format!(
                "  - {{ cmd: {:?}, runs: {}, wait_s: {:.1}, p50_s: {:.1}, err_pct: {:.0} }}",
                c.cmd_template,
                c.runs,
                c.total_wait_s,
                c.p50_wait_s,
                c.error_rate * 100.0
            ));
        }
    }
    if !rep.top_tokens.is_empty() {
        out.push("top_tokens:".to_string());
        for c in rep.top_tokens.iter().take(5) {
            out.push(format!(
                "  - {{ cmd: {:?}, runs: {}, eff_tokens: {}, trunc: {}, max_raw_bytes: {} }}",
                c.cmd_template,
                c.runs,
                c.effective_tokens,
                c.truncated_count,
                c.max_raw_stdout_bytes
            ));
        }
    }
    if !rep.top_errors.is_empty() {
        out.push("top_errors:".to_string());
        for e in rep.top_errors.iter().take(5) {
            out.push(format!(
                "  - {{ cmd: {:?}, errors: {}, runs: {}, err_pct: {:.0}, stderr: {:?} }}",
                e.cmd_template,
                e.error_count,
                e.total_runs,
                e.error_rate * 100.0,
                e.stderr_preview
            ));
        }
    }
    if !rep.polling_patterns.is_empty() {
        out.push("polling_patterns:".to_string());
        for p in rep.polling_patterns.iter().take(5) {
            out.push(format!(
                "  - {{ cmd: {:?}, shape: {:?}, sessions: {}, calls: {}, max: {}, wait_s: {:.1} }}",
                p.cmd_template,
                p.dominant_shape,
                p.sessions,
                p.total_calls,
                p.max_in_session,
                p.total_wait_s
            ));
        }
    }
    if !rep.repeat_patterns.is_empty() {
        out.push("repeat_patterns:".to_string());
        for p in rep.repeat_patterns.iter().take(5) {
            out.push(format!(
                "  - {{ cmd: {:?}, kind: {:?}, shape: {:?}, sessions: {}, calls: {}, max: {}, streak: {} }}",
                p.cmd_template,
                p.pattern_kind,
                p.dominant_shape,
                p.sessions,
                p.total_calls,
                p.max_in_session,
                p.max_consecutive
            ));
        }
    }
    out.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{
        CommandSpanRecord, SessionRecord, ToolCallRecord, insert_command_span, insert_tool_call,
        open_db, upsert_session,
    };

    fn test_db() -> Connection {
        open_db(std::path::Path::new(":memory:")).expect("in-memory db")
    }

    fn seed_session(conn: &Connection, sid: &str, agent: &str, started_at: i64, turns: i64) {
        upsert_session(
            conn,
            &SessionRecord {
                session_id: sid.to_string(),
                agent_kind: agent.to_string(),
                source_file: format!("/tmp/{sid}.jsonl"),
                repo_id: Some("repo-1".to_string()),
                repo_name: Some("owner/demo".to_string()),
                started_at: Some(started_at),
                ended_at: Some(started_at + 60_000),
                turn_count: turns,
                ..Default::default()
            },
        )
        .unwrap();
    }

    #[allow(clippy::too_many_arguments)]
    fn mk_span(
        id: &str,
        sid: &str,
        agent: &str,
        turn: i64,
        seq: i64,
        cat: &str,
        is_cli: bool,
        bin: &str,
        tpl: &str,
        raw: &str,
        exit: Option<i64>,
        dur: Option<i64>,
        toks: i64,
        raw_bytes: i64,
        trunc: bool,
        stderr: Option<&str>,
        piped: Option<&str>,
        started_at: i64,
    ) -> CommandSpanRecord {
        CommandSpanRecord {
            span_id: id.to_string(),
            session_id: Some(sid.to_string()),
            source_file: format!("/tmp/{sid}.jsonl"),
            source_kind: "transcript".to_string(),
            agent_kind: Some(agent.to_string()),
            turn_idx: turn,
            seq_idx: seq,
            repo_id: Some("repo-1".to_string()),
            repo_name: Some("owner/demo".to_string()),
            actor: "agent".to_string(),
            category: cat.to_string(),
            is_repo_cli: is_cli,
            cmd_bin: bin.to_string(),
            cmd_template: tpl.to_string(),
            raw_redacted: raw.to_string(),
            exit_code: exit,
            duration_ms: dur,
            stdout_bytes: toks * 4,
            raw_stdout_bytes: raw_bytes,
            stdout_tokens: toks,
            stderr_preview: stderr.map(str::to_string),
            piped_filter: piped.map(str::to_string),
            is_truncated: trunc,
            started_at,
            ..Default::default()
        }
    }

    #[test]
    fn matches_command_handles_bin_and_prefix() {
        assert!(matches_command("mise", "mise run verify", "mise"));
        assert!(matches_command(
            "/opt/homebrew/bin/mise",
            "mise run pr",
            "mise"
        ));
        assert!(matches_command("mise", "mise run preview", "mise run"));
        assert!(matches_command(
            "mise",
            "mise run preview:smoke",
            "mise run preview"
        ));
        assert!(!matches_command("git", "git status", "mise"));
        assert!(!matches_command(
            "mise",
            "mise run verify",
            "mise run preview"
        ));
    }

    #[test]
    fn matches_tool_call_handles_exact_and_mcp_prefix() {
        assert!(matches_tool_call("quineos_browser", "quineos_browser"));
        assert!(matches_tool_call("quineos_browser", "quineos"));
        assert!(matches_tool_call("mcp:quineos:quineos_browser", "quineos"));
        assert!(matches_tool_call(
            "mcp:quineos:quineos_browser",
            "quineos_browser"
        ));
        assert!(!matches_tool_call("read_file", "quineos"));
    }

    #[test]
    fn analyze_tool_ranks_time_tokens_errors_sandbox_and_polling() {
        let conn = test_db();
        let now = Utc::now().timestamp_millis();
        seed_session(&conn, "s1", "antigravity", now - 60_000, 12);
        seed_session(&conn, "s2", "codex", now - 30_000, 10);

        let spans = vec![
            // Slow command
            mk_span(
                "1",
                "s1",
                "antigravity",
                1,
                0,
                "repo_task",
                true,
                "mise",
                "mise run verify",
                "mise run verify -- --impact",
                Some(0),
                Some(45_000),
                1_200,
                4_800,
                false,
                None,
                None,
                now - 59_000,
            ),
            // Huge truncated token sink + pipe
            mk_span(
                "2",
                "s1",
                "antigravity",
                2,
                0,
                "repo_task",
                true,
                "mise",
                "mise run storybook:build",
                "mise run storybook:build | tail -n 50",
                Some(0),
                Some(8_000),
                9_000,
                120_000,
                true,
                None,
                Some("tail"),
                now - 58_000,
            ),
            mk_span(
                "3",
                "s2",
                "codex",
                1,
                0,
                "repo_task",
                true,
                "mise",
                "mise run storybook:build",
                "mise run storybook:build | head -n 40",
                Some(0),
                Some(7_000),
                8_500,
                110_000,
                true,
                None,
                Some("head"),
                now - 29_000,
            ),
            // Sandbox EPERM error followed by retry success (thrash + sandbox retried_ok)
            mk_span(
                "4",
                "s1",
                "antigravity",
                3,
                0,
                "repo_task",
                true,
                "mise",
                "mise run pr",
                "mise run pr -- status 10",
                Some(1),
                Some(400),
                80,
                320,
                false,
                Some(
                    "mise ERROR failed to ln -sf ... ~/.local/state/mise/trusted-configs/x: Operation not permitted (os error 1)",
                ),
                None,
                now - 57_000,
            ),
            mk_span(
                "5",
                "s1",
                "antigravity",
                4,
                0,
                "repo_task",
                true,
                "mise",
                "mise run pr",
                "mise run pr -- status 10",
                Some(0),
                Some(1_200),
                120,
                480,
                false,
                None,
                None,
                now - 56_000,
            ),
            mk_span(
                "6",
                "s1",
                "antigravity",
                5,
                0,
                "repo_task",
                true,
                "mise",
                "mise run pr",
                "mise run pr -- status 11",
                Some(1),
                Some(400),
                80,
                320,
                false,
                Some(
                    "mise ERROR failed to ln -sf ... ~/.local/state/mise/trusted-configs/x: Operation not permitted (os error 1)",
                ),
                None,
                now - 55_000,
            ),
            mk_span(
                "7",
                "s1",
                "antigravity",
                6,
                0,
                "repo_task",
                true,
                "mise",
                "mise run pr",
                "mise run pr -- status 11",
                Some(0),
                Some(1_000),
                120,
                480,
                false,
                None,
                None,
                now - 54_000,
            ),
            // Tight polling loop on mise run ci:status in s2
            mk_span(
                "8",
                "s2",
                "codex",
                2,
                0,
                "polling",
                true,
                "mise",
                "mise run ci:status",
                "mise run ci:status -- --run 441",
                Some(0),
                Some(2_000),
                300,
                1_200,
                false,
                None,
                None,
                now - 28_000,
            ),
            mk_span(
                "9",
                "s2",
                "codex",
                3,
                0,
                "polling",
                true,
                "mise",
                "mise run ci:status",
                "mise run ci:status -- --run 441",
                Some(0),
                Some(2_000),
                300,
                1_200,
                false,
                None,
                None,
                now - 25_000,
            ),
            mk_span(
                "10",
                "s2",
                "codex",
                4,
                0,
                "polling",
                true,
                "mise",
                "mise run ci:status",
                "mise run ci:status -- --run 441",
                Some(0),
                Some(2_000),
                300,
                1_200,
                false,
                None,
                None,
                now - 22_000,
            ),
            // Broken --help call
            mk_span(
                "11",
                "s1",
                "antigravity",
                7,
                0,
                "repo_task",
                true,
                "mise",
                "mise run verify --help",
                "mise run verify --help",
                Some(1),
                Some(300),
                50,
                200,
                false,
                Some("mise ERROR trusted-configs Operation not permitted"),
                None,
                now - 53_000,
            ),
            // Unrelated git command (must be excluded from mise counts, included in scope total)
            mk_span(
                "12",
                "s2",
                "codex",
                5,
                0,
                "vcs_ci",
                false,
                "git",
                "git status",
                "git status",
                Some(0),
                Some(100),
                40,
                160,
                false,
                None,
                None,
                now - 20_000,
            ),
        ];
        for sp in &spans {
            insert_command_span(&conn, sp).unwrap();
        }

        let range = TimeRange::from_window(Some(7 * 86_400_000), "7d");
        let rep = analyze_tool(&conn, Some("repo-1"), "mise", &range, 10).unwrap();

        assert_eq!(rep.summary.matched_command_runs, 11);
        assert_eq!(rep.summary.total_scope_command_runs, 12);
        assert_eq!(rep.summary.sessions, 2);
        assert_eq!(rep.summary.error_count, 3);
        assert_eq!(rep.summary.sandbox_error_count, 3);
        assert_eq!(rep.summary.truncated_count, 2);
        assert_eq!(rep.summary.broken_help_calls, 1);

        // Time ranking puts verify first (45s)
        assert_eq!(rep.slowest[0].cmd_template, "mise run verify");
        // Token ranking puts storybook:build first
        assert_eq!(rep.top_tokens[0].cmd_template, "mise run storybook:build");
        assert_eq!(rep.top_tokens[0].max_raw_stdout_bytes, 120_000);
        // Errors ranking puts pr first (2 errors)
        assert_eq!(rep.top_errors[0].cmd_template, "mise run pr");
        // Sandbox friction detected with 100% retry_ok on pr
        assert_eq!(rep.sandbox_friction.len(), 1);
        assert_eq!(
            rep.sandbox_friction[0].kind,
            "mise trust/state-dir sandbox EPERM"
        );
        // Retry thrash detected
        assert_eq!(rep.retry_thrash.len(), 1);
        assert_eq!(rep.retry_thrash[0].count, 2);
        // Polling pattern detected with tight_retry shape
        assert_eq!(rep.polling_patterns.len(), 1);
        assert_eq!(rep.polling_patterns[0].cmd_template, "mise run ci:status");
        assert_eq!(rep.polling_patterns[0].dominant_shape, "tight_retry");
        assert_eq!(rep.polling_patterns[0].max_consecutive, 3);
        // Failing repeated status command is classified as retry_burst, not a polling loop
        assert_eq!(rep.repeat_patterns.len(), 1);
        assert_eq!(rep.repeat_patterns[0].cmd_template, "mise run pr");
        assert_eq!(rep.repeat_patterns[0].pattern_kind, "retry_burst");
        // Pipe stripping detected
        assert_eq!(rep.pipe_stripping.len(), 1);
        assert_eq!(
            rep.pipe_stripping[0].cmd_template,
            "mise run storybook:build"
        );
        // Both md and llm formatters render cleanly
        let md = format_tool_report(&rep, "md");
        assert!(md.contains("# Tool Report: `mise`"));
        assert!(md.contains("## Top Commands by Time"));
        assert!(md.contains("## Top Commands by Tokens & Output Bloat"));
        assert!(md.contains("## Top Commands by Errors"));
        assert!(md.contains("## Polling & Repetition Patterns"));
        let llm = format_tool_report(&rep, "llm");
        assert!(llm.contains("tool: \"mise\""));
        assert!(llm.contains("polling_patterns:"));
    }

    #[test]
    fn analyze_tool_supports_mcp_prefix_and_missing_tool_hints() {
        let conn = test_db();
        let now = Utc::now().timestamp_millis();
        seed_session(&conn, "s1", "antigravity", now - 60_000, 6);

        let calls: Vec<ToolCallRecord> = (0..4)
            .map(|i| ToolCallRecord {
                call_id: format!("tc-{i}"),
                session_id: "s1".to_string(),
                source_file: "/tmp/s1.jsonl".to_string(),
                agent_kind: "antigravity".to_string(),
                repo_id: Some("repo-1".to_string()),
                repo_name: Some("owner/demo".to_string()),
                turn_idx: i + 1,
                seq_idx: 0,
                tool_name: "mcp:quineos:quineos_browser".to_string(),
                is_mcp: true,
                is_error: i == 0,
                duration_ms: Some(1500),
                output_bytes: 8000,
                output_tokens: 2000,
                is_truncated: i == 1,
                error_preview: if i == 0 {
                    Some("session closed".to_string())
                } else {
                    None
                },
                started_at: now - 50_000 + i * 1000,
                ..Default::default()
            })
            .collect();
        for tc in &calls {
            insert_tool_call(&conn, tc).unwrap();
        }

        let range = TimeRange::from_window(Some(7 * 86_400_000), "7d");
        let rep = analyze_tool(&conn, Some("repo-1"), "quineos", &range, 10).unwrap();
        assert_eq!(rep.summary.matched_tool_calls, 4);
        assert_eq!(rep.non_shell_tools.len(), 1);
        assert_eq!(rep.non_shell_tools[0].error_count, 1);
        assert_eq!(rep.non_shell_tools[0].burst_sessions, 1);

        let missing = analyze_tool(&conn, Some("repo-1"), "nonexistent", &range, 10).unwrap();
        assert_eq!(missing.summary.matched_command_runs, 0);
        assert_eq!(missing.summary.matched_tool_calls, 0);
        assert!(!missing.available_tools.is_empty());
        let md = format_tool_report(&missing, "md");
        assert!(md.contains("Top tools observed in this scope:"));
    }
}

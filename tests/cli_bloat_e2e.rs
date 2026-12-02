use bottledeck::config::AdapterRoots;
use bottledeck::db::open_db;
use bottledeck::ingest::{PARSER_VERSION, sync_all};
use chrono::Utc;
use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;

fn fixture_tmp() -> TempDir {
    let base = std::env::var_os("BOTTLEDECK_TEST_TMP")
        .or_else(|| std::env::var_os("HOME"))
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    tempfile::Builder::new()
        .prefix(".bottledeck-e2e-")
        .tempdir_in(base)
        .unwrap()
}

fn init_git_repo(dir: &Path, remote_url: &str) {
    fs::create_dir_all(dir).unwrap();
    let run = |args: &[&str]| {
        let st = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .status()
            .unwrap();
        assert!(st.success(), "git {args:?} failed");
    };
    run(&["init"]);
    fs::write(dir.join("README.md"), "# test repo\n").unwrap();
    fs::write(dir.join("mise.toml"), "[tasks.verify]\nrun = \"true\"\n").unwrap();
    run(&["add", "."]);
    run(&["commit", "-m", "init"]);
    run(&["remote", "add", "origin", remote_url]);
}

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_bottledeck")
}

fn run_bd(home: &Path, state_dir: &Path, args: &[&str]) -> (bool, String, String) {
    let out = Command::new(bin())
        .args(args)
        .env("HOME", home)
        .env("BOTTLEDECK_STATE_DIR", state_dir)
        .env("CLAUDE_CONFIG_DIR", home.join(".claude"))
        .env("CODEX_HOME", home.join(".codex"))
        .env("ANTIGRAVITY_CONFIG_DIR", home.join(".gemini/config"))
        .output()
        .expect("failed to execute bottledeck binary");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

fn iso(ms: i64) -> String {
    chrono::DateTime::from_timestamp_millis(ms)
        .unwrap()
        .to_rfc3339()
}

/// E2E 1 & 2: Pre-truncation raw bytes (`steps/<N>/output.txt` + `<truncated X of Y bytes>` +
/// Codex `Original token count`) AND shell-command truncation sorting/columns (`--sort truncated` / `--sort raw`).
#[test]
fn e2e_pre_truncation_raw_bytes_and_shell_truncation_sorting() {
    let tmp = fixture_tmp();
    let home = tmp.path().join("home");
    let state_dir = tmp.path().join("state");
    let repo_dir = home.join("code/demo-app");
    init_git_repo(&repo_dir, "git@github.com:acme/demo-app.git");

    let agy_conv = home.join(".gemini/antigravity-cli/brain/conv-trunc/.system_generated");
    fs::create_dir_all(agy_conv.join("logs")).unwrap();
    fs::create_dir_all(agy_conv.join("steps/4")).unwrap();
    fs::create_dir_all(home.join(".codex/sessions/2026")).unwrap();

    // Real 131,072-byte overflow file on disk for Antigravity step 4
    let step4_path = agy_conv.join("steps/4/output.txt");
    fs::write(&step4_path, "x".repeat(131_072)).unwrap();

    let now = Utc::now().timestamp_millis();
    let t0 = now - 3_600_000;

    let truncated_agy_preview = format!(
        "The tool's output was truncated due to being too long. You can find the full output in a file at file://{}.\n\n\
         Here is a preview with the middle of the output truncated:\n\
         Created At: {}\nCompleted At: {}\nCommand exited with code 0.\n\nCommand output:\n\
         {{\"previews\":[\"p1\"]}}\n<truncated 120000 of 125100 bytes from the middle of the output>\n{{\"ok\":true}}",
        step4_path.display(),
        iso(t0 + 1000),
        iso(t0 + 2000)
    );

    let agy_lines = [
        serde_json::json!({
            "type": "USER_INPUT",
            "created_at": iso(t0),
            "content": format!("Check preview status in {}", repo_dir.display())
        }),
        serde_json::json!({
            "type": "PLANNER_RESPONSE",
            "step_index": 3,
            "created_at": iso(t0 + 500),
            "model": "gemini-4-neon-high",
            "input_tokens": 500,
            "cache_read_tokens": 1000,
            "output_tokens": 100,
            "tool_calls": [
                { "name": "read_file", "args": { "Path": repo_dir.join("README.md").display().to_string() } },
                { "name": "run_command", "args": { "CommandLine": "mise run platform:host -- preview status" } },
                { "name": "run_command", "args": { "CommandLine": "mise run platform:host -- preview status" } },
                { "name": "run_command", "args": { "CommandLine": "mise run doctor" } }
            ]
        }),
        serde_json::json!({
            "type": "GENERIC",
            "created_at": iso(t0 + 1000),
            "content": "Showing lines 1-1 of 1\n1: # test repo"
        }),
        serde_json::json!({
            "type": "GENERIC",
            "created_at": iso(t0 + 2500),
            "content": truncated_agy_preview
        }),
        serde_json::json!({
            "type": "GENERIC",
            "created_at": iso(t0 + 4500),
            "content": truncated_agy_preview
        }),
        serde_json::json!({
            "type": "GENERIC",
            "created_at": iso(t0 + 5500),
            "content": "Command exited with code 0.\n\nCommand output:\nok"
        }),
    ];
    fs::write(
        agy_conv.join("logs/transcript_full.jsonl"),
        agy_lines
            .iter()
            .map(|v| v.to_string())
            .collect::<Vec<_>>()
            .join("\n"),
    )
    .unwrap();

    // Codex session with Original token count: 9000 (36,000 raw bytes) on mise run storybook:build
    let codex_lines = [
        serde_json::json!({
            "timestamp": iso(t0 + 10_000),
            "type": "session_meta",
            "payload": { "id": "codex-trunc-1", "cwd": repo_dir.display().to_string(), "originator": "codex_cli", "cli_version": "0.171.0" }
        }),
        serde_json::json!({
            "timestamp": iso(t0 + 11_000),
            "type": "response_item",
            "payload": { "type": "function_call", "call_id": "c1", "name": "exec_command", "arguments": "{\"cmd\":\"mise run storybook:build\"}" }
        }),
        serde_json::json!({
            "timestamp": iso(t0 + 15_000),
            "type": "response_item",
            "payload": {
                "type": "function_call_output",
                "call_id": "c1",
                "output": "Chunk ID: abc\nWall time: 4.0 seconds\nProcess exited with code 0\nOriginal token count: 9000\nTotal output lines: 420\nOutput:\nbuilding chunks..."
            }
        }),
    ];
    fs::write(
        home.join(".codex/sessions/2026/rollout-trunc.jsonl"),
        codex_lines
            .iter()
            .map(|v| v.to_string())
            .collect::<Vec<_>>()
            .join("\n"),
    )
    .unwrap();

    let (ok, sync_out, sync_err) = run_bd(&home, &state_dir, &["sync"]);
    assert!(ok, "sync failed: {sync_err}\n{sync_out}");

    // Verify `--sort raw --format json` surfaces true 131 KB raw size (not capped at ~10 KB!)
    let (ok, raw_json, err) = run_bd(
        &home,
        &state_dir,
        &[
            "commands",
            "--repo",
            "acme/demo-app",
            "--sort",
            "raw",
            "--format",
            "json",
            "--no-sync",
        ],
    );
    assert!(ok, "commands --sort raw failed: {err}");
    let rows: Vec<Value> = serde_json::from_str(&raw_json).unwrap();
    assert!(!rows.is_empty());
    assert_eq!(rows[0]["cmd_template"], "mise run platform:host preview");
    assert_eq!(rows[0]["truncated_count"], 2);
    assert_eq!(rows[0]["truncated_rate"], 1.0);
    assert_eq!(rows[0]["max_raw_stdout_bytes"], 131_072);
    assert_eq!(rows[0]["total_raw_stdout_bytes"], 262_144);

    let sb = rows
        .iter()
        .find(|r| r["cmd_template"] == "mise run storybook:build")
        .expect("expected storybook:build in commands");
    assert_eq!(sb["truncated_count"], 1);
    assert_eq!(sb["max_raw_stdout_bytes"], 36_000);

    // Verify `--sort truncated --format md` includes Trunc & Max Raw columns
    let (ok, trunc_md, err) = run_bd(
        &home,
        &state_dir,
        &[
            "commands",
            "--repo",
            "acme/demo-app",
            "--sort",
            "truncated",
            "--format",
            "md",
            "--no-sync",
        ],
    );
    assert!(ok, "commands --sort truncated failed: {err}");
    assert!(trunc_md.contains("| Trunc | Max Raw |"));
    assert!(trunc_md.contains("128.0 KB"));
    assert!(trunc_md.contains("2 (100%)"));

    // Verify `inspect` exposes pre-truncation raw size in both md and json
    let (ok, insp_md, err) = run_bd(
        &home,
        &state_dir,
        &[
            "inspect",
            "mise run platform:host preview",
            "--repo",
            "acme/demo-app",
            "--no-sync",
        ],
    );
    assert!(ok, "inspect failed: {err}");
    assert!(
        insp_md.contains("truncated, raw 128.0 KB"),
        "expected raw 128.0 KB in inspect output, got:\n{insp_md}"
    );
}

/// E2E 3: `noisy_task_output` surfaces in headline `report` (despite many `repeated_file_reread`
/// and `polling_tax` findings) AND low-frequency truncated tasks surface in `issues`.
#[test]
fn e2e_noisy_task_output_surfaces_in_headline_report_and_issues() {
    let tmp = fixture_tmp();
    let home = tmp.path().join("home");
    let state_dir = tmp.path().join("state");
    let repo_dir = home.join("code/crowded-repo");
    init_git_repo(&repo_dir, "git@github.com:acme/crowded-repo.git");
    fs::create_dir_all(home.join(".codex/sessions/2026")).unwrap();

    let now = Utc::now().timestamp_millis();
    let big_file_body = "let line = 1;\n".repeat(450);

    // Create 6 sessions so 6 different files each have high repeated_file_reread scores,
    // plus 4 different sleep/polling loops, plus 2 truncated mise tasks (only 2 runs each,
    // small post-truncation preview < 1,200 toks, large raw pre-truncation size).
    for s_idx in 0..6 {
        let t0 = now - 3_600_000 + (s_idx as i64) * 60_000;
        let mut lines = vec![serde_json::json!({
            "timestamp": iso(t0),
            "type": "session_meta",
            "payload": {
                "id": format!("codex-crowd-{s_idx}"),
                "cwd": repo_dir.display().to_string(),
                "originator": "codex_cli",
                "cli_version": "0.171.0"
            }
        })];
        let mut call_n = 0;

        // 6 heavy repeated_file_reread files (each read 4x per session across 6 sessions)
        for f_idx in 0..6 {
            for r in 0..4 {
                call_n += 1;
                let cid = format!("rd_{s_idx}_{f_idx}_{r}");
                let cmd = format!("cat src/big_file_{f_idx}.rs");
                lines.push(serde_json::json!({
                    "timestamp": iso(t0 + call_n * 100),
                    "type": "response_item",
                    "payload": { "type": "function_call", "call_id": cid, "name": "exec_command", "arguments": serde_json::json!({"cmd": cmd}).to_string() }
                }));
                lines.push(serde_json::json!({
                    "timestamp": iso(t0 + call_n * 100 + 50),
                    "type": "response_item",
                    "payload": { "type": "function_call_output", "call_id": cid, "output": format!("Process exited with code 0\nOutput:\n{big_file_body}") }
                }));
            }
        }

        // 4 different polling loops
        for p_idx in 0..4 {
            let poll_cmd = match p_idx {
                0 => "sleep 5",
                1 => "mise run job -- wait job1",
                2 => "mise run ci:status -- --run 1",
                _ => "mise run preview -- status",
            };
            for r in 0..5 {
                call_n += 1;
                let cid = format!("pl_{s_idx}_{p_idx}_{r}");
                lines.push(serde_json::json!({
                    "timestamp": iso(t0 + call_n * 100),
                    "type": "response_item",
                    "payload": { "type": "function_call", "call_id": cid, "name": "exec_command", "arguments": serde_json::json!({"cmd": poll_cmd}).to_string() }
                }));
                lines.push(serde_json::json!({
                    "timestamp": iso(t0 + call_n * 100 + 50),
                    "type": "response_item",
                    "payload": { "type": "function_call_output", "call_id": cid, "output": "Wall time: 3.0 seconds\nProcess exited with code 0\nOutput:\nstill running" }
                }));
            }
        }

        // Only in sessions 0 and 1: truncated `mise run platform:host -- preview status` (128 KB raw, small clipped preview)
        // and `mise run storybook:build` (30 KB raw, small clipped preview)
        if s_idx < 2 {
            call_n += 1;
            let cid = format!("ph_{s_idx}");
            lines.push(serde_json::json!({
                "timestamp": iso(t0 + call_n * 100),
                "type": "response_item",
                "payload": { "type": "function_call", "call_id": cid, "name": "exec_command", "arguments": "{\"cmd\":\"mise run platform:host -- preview status\"}" }
            }));
            lines.push(serde_json::json!({
                "timestamp": iso(t0 + call_n * 100 + 50),
                "type": "response_item",
                "payload": { "type": "function_call_output", "call_id": cid, "output": "Process exited with code 0\nOriginal token count: 32000\nTotal output lines: 900\nOutput:\n{\"ok\":true}\n<truncated 120000 of 128000 bytes from the middle of the output>" }
            }));

            call_n += 1;
            let cid2 = format!("sb_{s_idx}");
            lines.push(serde_json::json!({
                "timestamp": iso(t0 + call_n * 100),
                "type": "response_item",
                "payload": { "type": "function_call", "call_id": cid2, "name": "exec_command", "arguments": "{\"cmd\":\"mise run storybook:build\"}" }
            }));
            lines.push(serde_json::json!({
                "timestamp": iso(t0 + call_n * 100 + 50),
                "type": "response_item",
                "payload": { "type": "function_call_output", "call_id": cid2, "output": "Process exited with code 0\nOriginal token count: 7800\nTotal output lines: 300\nOutput:\nvite build done" }
            }));
        }

        fs::write(
            home.join(format!(".codex/sessions/2026/crowd-{s_idx}.jsonl")),
            lines
                .iter()
                .map(|v| v.to_string())
                .collect::<Vec<_>>()
                .join("\n"),
        )
        .unwrap();
    }

    let (ok, _, err) = run_bd(&home, &state_dir, &["sync"]);
    assert!(ok, "sync failed: {err}");

    // 1. Headline report (default top-10) must cap single-kind dominance and surface noisy_task_output
    let (ok, rep_json, err) = run_bd(
        &home,
        &state_dir,
        &[
            "report",
            "--repo",
            "acme/crowded-repo",
            "--window",
            "7d",
            "--format",
            "json",
            "--no-sync",
        ],
    );
    assert!(ok, "report failed: {err}");
    let rep: Value = serde_json::from_str(&rep_json).unwrap();
    let opps = rep["opportunities"].as_array().unwrap();
    let reread_count = opps
        .iter()
        .filter(|o| o["kind"] == "repeated_file_reread")
        .count();
    assert!(
        reread_count <= 2,
        "repeated_file_reread should not crowd out headline report (got {reread_count})"
    );
    let noisy_in_report = opps.iter().any(|o| {
        o["kind"] == "noisy_task_output" && o["target"] == "mise run platform:host preview"
    });
    assert!(
        noisy_in_report,
        "expected noisy_task_output:mise run platform:host preview in headline report, got: {opps:?}"
    );

    // 2. `bottledeck issues` must track both truncated low-frequency tasks as active
    let (ok, issues_json, err) = run_bd(
        &home,
        &state_dir,
        &[
            "issues",
            "--repo",
            "acme/crowded-repo",
            "--window",
            "7d",
            "--format",
            "json",
            "--no-sync",
        ],
    );
    assert!(ok, "issues failed: {err}");
    let iss: Value = serde_json::from_str(&issues_json).unwrap();
    let issue_list = iss["issues"].as_array().unwrap();
    for expected_key in [
        "noisy_task_output:mise run platform:host preview",
        "noisy_task_output:mise run storybook:build",
    ] {
        let track = issue_list
            .iter()
            .find(|t| t["key"] == expected_key)
            .unwrap_or_else(|| panic!("missing expected issue {expected_key} in {issue_list:?}"));
        assert_eq!(
            track["affected"], 2,
            "expected 2 affected sessions for {expected_key}"
        );
        assert_eq!(
            track["exposed"], 2,
            "expected 2 exposed sessions for {expected_key}"
        );
    }
}

/// E2E 4 & 5: `mise -C <dir> run <task>` preserves the task name (no `mise run -C` bucket) AND
/// Antigravity `.quine/worktrees/<repo>/<wt>` deleted-worktree paths resolve to the parent repo.
#[test]
fn e2e_mise_global_flags_and_quine_deleted_worktree_attribution() {
    let tmp = fixture_tmp();
    let home = tmp.path().join("home");
    let state_dir = tmp.path().join("state");
    let repo_dir = home.join("code/quineos-sim");
    init_git_repo(&repo_dir, "git@github.com:acme/quineos-sim.git");

    // Seed the real checkout first via a tiny Codex session so WorkspaceResolver knows `quineos-sim`
    let now = Utc::now().timestamp_millis();
    let t0 = now - 3_600_000;
    fs::create_dir_all(home.join(".codex/sessions/2026")).unwrap();
    fs::write(
        home.join(".codex/sessions/2026/seed.jsonl"),
        [
            serde_json::json!({
                "timestamp": iso(t0),
                "type": "session_meta",
                "payload": { "id": "seed-1", "cwd": repo_dir.display().to_string(), "originator": "codex_cli" }
            }),
            serde_json::json!({
                "timestamp": iso(t0 + 1000),
                "type": "response_item",
                "payload": { "type": "function_call", "call_id": "s1", "name": "exec_command", "arguments": "{\"cmd\":\"git status --short\"}" }
            }),
            serde_json::json!({
                "timestamp": iso(t0 + 1500),
                "type": "response_item",
                "payload": { "type": "function_call_output", "call_id": "s1", "output": "Process exited with code 0\nOutput:\n" }
            }),
        ]
        .iter()
        .map(|v| v.to_string())
        .collect::<Vec<_>>()
        .join("\n"),
    )
    .unwrap();

    // Antigravity session whose ONLY workspace reference is a deleted `/Users/testuser/.quine/worktrees/quineos-sim/quine-deadbeef`
    // inside USER_INPUT and `mise -C ...` commands (no file tool calls).
    let deleted_wt = "/Users/testuser/.quine/worktrees/quineos-sim/quine-deadbeef";
    assert!(!Path::new(deleted_wt).exists());
    let agy_logs = home.join(".gemini/antigravity-cli/brain/conv-mise-c/.system_generated/logs");
    fs::create_dir_all(&agy_logs).unwrap();
    let agy_events = [
        serde_json::json!({
            "type": "USER_INPUT",
            "created_at": iso(t0 + 5000),
            "content": format!("Work in deleted worktree {deleted_wt}")
        }),
        serde_json::json!({
            "type": "PLANNER_RESPONSE",
            "step_index": 1,
            "created_at": iso(t0 + 6000),
            "model": "gemini-4-neon-high",
            "input_tokens": 300,
            "cache_read_tokens": 0,
            "output_tokens": 50,
            "tool_calls": [
                { "name": "run_command", "args": { "CommandLine": format!("mise -C {deleted_wt} run preview -- list") } },
                { "name": "run_command", "args": { "CommandLine": format!("mise --cd={deleted_wt} -q run verify -- --scope web") } },
                { "name": "run_command", "args": { "CommandLine": format!("mise -C {deleted_wt} run job -- wait abc123") } },
                { "name": "run_command", "args": { "CommandLine": format!("mise -C {deleted_wt} x -- gh issue list") } }
            ]
        }),
        serde_json::json!({ "type": "GENERIC", "created_at": iso(t0 + 7000), "content": "Command exited with code 0.\n\nCommand output:\n[]" }),
        serde_json::json!({ "type": "GENERIC", "created_at": iso(t0 + 8000), "content": "Command exited with code 0.\n\nCommand output:\nok" }),
        serde_json::json!({ "type": "GENERIC", "created_at": iso(t0 + 9000), "content": "Command exited with code 0.\n\nCommand output:\ndone" }),
        serde_json::json!({ "type": "GENERIC", "created_at": iso(t0 + 10000), "content": "Command exited with code 0.\n\nCommand output:\n[]" }),
    ];
    fs::write(
        agy_logs.join("transcript_full.jsonl"),
        agy_events
            .iter()
            .map(|v| v.to_string())
            .collect::<Vec<_>>()
            .join("\n"),
    )
    .unwrap();

    let (ok, _, err) = run_bd(&home, &state_dir, &["sync"]);
    assert!(ok, "sync failed: {err}");

    // Verify all 4 commands attributed to `acme/quineos-sim` with proper task names and zero `mise run -C`
    let (ok, cmds_json, err) = run_bd(
        &home,
        &state_dir,
        &[
            "commands",
            "--repo",
            "acme/quineos-sim",
            "--format",
            "json",
            "--no-sync",
        ],
    );
    assert!(ok, "commands failed: {err}");
    let cmds: Vec<Value> = serde_json::from_str(&cmds_json).unwrap();
    let templates: Vec<&str> = cmds
        .iter()
        .filter_map(|c| c["cmd_template"].as_str())
        .collect();
    assert!(
        !templates.contains(&"mise run -C"),
        "mise -C collapsed into `mise run -C`: {templates:?}"
    );
    for expected in [
        "mise run preview list",
        "mise run verify --scope=web",
        "mise run job wait",
        "mise x gh",
    ] {
        assert!(
            templates.contains(&expected),
            "expected template `{expected}` in {templates:?}"
        );
    }
}

/// E2E 6: Antigravity skill install (`agent-guide --install`) + `doctor` detection.
#[test]
fn e2e_antigravity_skill_install_and_doctor() {
    let tmp = fixture_tmp();
    let home = tmp.path().join("home");
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(home.join(".claude")).unwrap();
    fs::create_dir_all(home.join(".codex")).unwrap();
    fs::create_dir_all(home.join(".gemini/config")).unwrap();

    // Before install: doctor reports antigravity skill absent
    let (ok, doc_before, err) = run_bd(&home, &state_dir, &["doctor"]);
    assert!(ok, "doctor before install failed: {err}");
    assert!(
        doc_before.contains("[antigravity] (absent"),
        "expected absent antigravity skill in doctor output:\n{doc_before}"
    );

    // Install for all detected harnesses
    let (ok, inst_out, err) = run_bd(
        &home,
        &state_dir,
        &["agent-guide", "--install", "--target", "all"],
    );
    assert!(ok, "agent-guide --install failed: {err}\n{inst_out}");
    assert!(inst_out.contains("for antigravity:"));

    let agy_skill = home.join(".gemini/config/skills/bottledeck/SKILL.md");
    assert!(agy_skill.is_file(), "Antigravity SKILL.md was not created");
    let content = fs::read_to_string(&agy_skill).unwrap();
    assert!(content.starts_with("---\nname: bottledeck\ndescription: "));
    assert!(content.contains("effective/tokens/raw/truncated/wait/runs/errors/pipes"));

    // After install: doctor reports antigravity skill up to date (no longer absent/outdated)
    let (ok, doc_after, err) = run_bd(&home, &state_dir, &["doctor"]);
    assert!(ok, "doctor after install failed: {err}");
    assert!(
        doc_after.contains("[antigravity]") && !doc_after.contains("[antigravity] (absent"),
        "expected installed antigravity skill in doctor output:\n{doc_after}"
    );
    assert!(
        !doc_after.contains("outdated"),
        "freshly installed skills should not be outdated:\n{doc_after}"
    );

    // Explicit `--target antigravity` also succeeds cleanly
    let (ok, target_out, err) = run_bd(
        &home,
        &state_dir,
        &["agent-guide", "--install", "--target", "antigravity"],
    );
    assert!(ok, "--target antigravity failed: {err}\n{target_out}");
    assert!(target_out.contains("for antigravity:"));
}

/// E2E 7: Ledger created at PARSER_VERSION=1 auto-reparses cleanly on upgrade to PARSER_VERSION=2.
#[test]
fn e2e_parser_version_upgrade_reingests_raw_bytes_and_mise_c() {
    let tmp = fixture_tmp();
    let repo_dir = tmp.path().join("demo");
    init_git_repo(&repo_dir, "git@github.com:acme/demo.git");

    let agy_root = tmp.path().join("agy");
    let logs = agy_root.join("brain/conv-v1/.system_generated/logs");
    fs::create_dir_all(&logs).unwrap();
    let now = Utc::now().timestamp_millis();
    fs::write(
        logs.join("transcript_full.jsonl"),
        [
            serde_json::json!({
                "type": "USER_INPUT",
                "created_at": iso(now - 5000),
                "content": format!("run in {}", repo_dir.display())
            }),
            serde_json::json!({
                "type": "PLANNER_RESPONSE",
                "step_index": 1,
                "created_at": iso(now - 4000),
                "model": "gemini-4-neon-high",
                "input_tokens": 100,
                "cache_read_tokens": 0,
                "output_tokens": 20,
                "tool_calls": [
                    { "name": "run_command", "args": { "CommandLine": format!("mise -C {} run preview -- list", repo_dir.display()) } }
                ]
            }),
            serde_json::json!({
                "type": "GENERIC",
                "created_at": iso(now - 3000),
                "content": "The tool's output was truncated due to being too long.\n<truncated 50000 of 61000 bytes from the middle of the output>"
            }),
        ]
        .iter()
        .map(|v| v.to_string())
        .collect::<Vec<_>>()
        .join("\n"),
    )
    .unwrap();

    let db_path = tmp.path().join("ledger.db");
    let mut conn = open_db(&db_path).unwrap();
    let roots = AdapterRoots {
        claude: vec![],
        codex: vec![],
        antigravity: vec![agy_root],
        kimi: vec![],
        spans: tmp.path().join("spans.jsonl"),
    };

    // Simulate an older v1 ledger by syncing, then rewinding user_version to 1 and corrupting the row
    let first = sync_all(&mut conn, &roots, false).unwrap();
    assert_eq!(first.spans_inserted, 1);
    conn.execute("PRAGMA user_version = 1", []).unwrap();
    conn.execute(
        "UPDATE command_spans SET cmd_template = 'mise run -C', raw_stdout_bytes = 0",
        [],
    )
    .unwrap();

    // Next normal sync must detect PARSER_VERSION bump, auto-reparse, and repair both fields
    let second = sync_all(&mut conn, &roots, false).unwrap();
    assert!(
        second.full_reparse,
        "expected automatic full_reparse on version bump"
    );
    let ver: i64 = conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(ver, PARSER_VERSION);

    let (tpl, raw_bytes, is_trunc): (String, i64, i64) = conn
        .query_row(
            "SELECT cmd_template, raw_stdout_bytes, is_truncated FROM command_spans LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(tpl, "mise run preview list");
    assert_eq!(raw_bytes, 61_000);
    assert_eq!(is_trunc, 1);
}

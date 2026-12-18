//! Drives the real `ids` binary.

use std::path::Path;
use std::process::{Command, Output};

fn ids(args: &[&str], cwd: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ids")).args(args).current_dir(cwd).env("NO_COLOR", "1").output().expect("run ids")
}

fn rules_dir() -> String {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules").to_string_lossy().into_owned()
}

#[test]
fn synth_then_pcap_json() {
    let dir = tempfile::tempdir().unwrap();
    let out = ids(&["synth", "demo.pcap"], dir.path());
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stdout).contains("syn-flood"));

    let rules = rules_dir();
    let out = ids(&["--rules", &rules, "pcap", "demo.pcap", "--json", "--alert-log", "alerts.jsonl"], dir.path());
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8(out.stdout).unwrap();
    let alerts: Vec<serde_json::Value> = stdout.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert!(alerts.len() >= 20);
    assert!(alerts.iter().any(|a| a["rule_id"] == "BHV-PORTSCAN"));
    assert!(alerts.iter().all(|a| !a["sensor"].as_str().unwrap().is_empty()));
    // The alert log holds the same alerts.
    let log = std::fs::read_to_string(dir.path().join("alerts.jsonl")).unwrap();
    assert_eq!(log.lines().count(), alerts.len());
    // The summary goes to stderr.
    assert!(String::from_utf8_lossy(&out.stderr).contains("summary"));
}

#[test]
fn min_severity_filters() {
    let dir = tempfile::tempdir().unwrap();
    assert!(ids(&["synth", "d.pcap"], dir.path()).status.success());
    let rules = rules_dir();
    let out = ids(
        &["--rules", &rules, "--no-alert-log", "--min-severity", "critical", "pcap", "d.pcap", "--json"],
        dir.path(),
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.lines().count() >= 1);
    assert!(stdout.lines().all(|l| l.contains("\"severity\":\"critical\"")));
}

#[test]
fn rules_check_and_errors() {
    let dir = tempfile::tempdir().unwrap();
    let rules = rules_dir();
    let out = ids(&["--rules", &rules, "rules", "check"], dir.path());
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).starts_with("OK:"));

    std::fs::write(dir.path().join("bad.yaml"), "- { id: X, title: x, network: { proto: sctp } }").unwrap();
    let out = ids(&["--rules", "bad.yaml", "rules", "check"], dir.path());
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("unknown proto"));

    let out = ids(&["--rules", "nope", "pcap", "missing.pcap"], dir.path());
    assert!(!out.status.success());
}

#[test]
fn config_output_round_trips() {
    let dir = tempfile::tempdir().unwrap();
    let out = ids(&["config"], dir.path());
    assert!(out.status.success());
    std::fs::write(dir.path().join("ids.toml"), &out.stdout).unwrap();
    // ./ids.toml is picked up automatically and must parse.
    let again = ids(&["config"], dir.path());
    assert!(again.status.success(), "{}", String::from_utf8_lossy(&again.stderr));
    assert_eq!(out.stdout, again.stdout);
}

#[test]
fn example_config_is_valid() {
    let example = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config/ids.example.toml");
    let dir = tempfile::tempdir().unwrap();
    let out = ids(&["--config", example.to_str().unwrap(), "config"], dir.path());
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
}

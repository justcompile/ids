//! The detection engine.
//!
//! Three complementary methods run over the same event stream:
//!
//! * **Signatures** ([`rules`]) – YAML rules matching packet headers, payload
//!   content/regex, parsed HTTP and DNS fields, or host event fields.
//! * **Behaviour** ([`behavior`]) – stateful heuristics: port scans, SYN
//!   floods, brute force, DNS tunnelling, C2 beaconing, auth failures and file
//!   integrity changes.
//! * **Anomaly** ([`anomaly`]) – per-host EWMA baselines of traffic volume and
//!   fan-out, flagging large z-score deviations.
//!
//! Alongside them, [`intel`] matches known-bad addresses, domains and JA4
//! fingerprints from threat-intelligence lists.
//!
//! Alerts matching a [`suppress`] entry are dropped before they are counted.
//!
//! [`Engine`] wires them together and keeps statistics.

pub mod anomaly;
pub mod behavior;
pub mod engine;
pub mod intel;
pub mod rules;
pub mod suppress;
pub mod window;

pub use engine::{Engine, EngineSnapshot};
pub use rules::{load_rules, RuleSet};
pub use suppress::Suppressions;

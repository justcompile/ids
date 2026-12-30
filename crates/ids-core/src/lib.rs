//! Core types shared by every IDS component.
//!
//! * [`alert`] – the alert record every detector produces (EVE-style JSON).
//! * [`event`] – host telemetry events (processes, files, auth, log lines).
//! * [`config`] – the TOML configuration model with sensible defaults.
//! * [`sink`] – where alerts go: console, JSON-lines file, HTTP forwarder.

pub mod alert;
pub mod config;
pub mod event;
pub mod sink;
pub mod util;

pub use alert::{Alert, AlertProcess, AlertSource, DetectionKind, K8sEndpoint, K8sPod, Severity};
pub use config::Config;
pub use event::{AuthOutcome, FileChangeKind, HostEvent, HostEventKind};

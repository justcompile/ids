//! Host-based monitoring. Each monitor produces [`ids_core::HostEvent`]s that
//! the detection engine turns into alerts.
//!
//! * [`fim`] – file integrity monitoring with a persisted SHA-256 baseline.
//! * [`logs`] – rotation-aware log tailing, command sources (macOS
//!   `log stream`) and authentication line parsing.
//! * [`process`] – new-process monitoring by periodic process table diff.
//! * [`agent`] – runs the monitors on background threads.

pub mod agent;
pub mod fim;
pub mod logs;
pub mod process;

pub use agent::HostAgent;

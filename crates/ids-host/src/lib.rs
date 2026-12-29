//! Host-based monitoring. Each monitor produces [`ids_core::HostEvent`]s that
//! the detection engine turns into alerts.
//!
//! * [`fim`] – file integrity monitoring with a persisted SHA-256 baseline.
//! * [`logs`] – rotation-aware log tailing, command sources (macOS
//!   `log stream`) and authentication line parsing.
//! * [`process`] – new-process monitoring by periodic process table diff.
//! * `ebpf` – new processes from the kernel as they start (Linux).
//! * [`connections`] – which process opened each TCP connection (Linux), for
//!   the sensor to name in network alerts.
//! * [`agent`] – runs the monitors on background threads.

pub mod agent;
#[cfg(any(target_os = "linux", test))]
mod btf;
pub mod cgroups;
pub mod connections;
#[cfg(target_os = "linux")]
pub mod ebpf;
pub mod fim;
pub mod kubernetes;
pub mod logs;
#[cfg(unix)]
mod pod_socket;
pub mod process;

pub use agent::HostAgent;

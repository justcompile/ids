//! Central collector and dashboard.
//!
//! * Keeps the most recent alerts in memory ([`ServerState`]).
//! * Serves a REST API, a Server-Sent Events stream of live alerts and an
//!   embedded single-page dashboard.
//! * Accepts alerts and heartbeats from remote sensors/agents on
//!   `POST /api/ingest` (optionally protected by a bearer token).

mod api;
mod state;

pub use api::{router, serve};
pub use state::{AlertFilter, Ingest, SensorInfo, ServerSink, ServerState};

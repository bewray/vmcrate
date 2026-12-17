//! vmcrate — sandboxed VM manager for AI agents (public API root).
//!
//! Layering follows the gogpu/wgpu principle: "If implementation CAN be
//! hidden — it MUST be hidden." This crate root is the public API surface:
//! `api` (backend-agnostic VM operations) and the command-plane modules the
//! binary drives. The `backends` HAL trait and its implementations are
//! crate-internal. Implementation details live in `pub(crate)` modules and
//! stay out of the public API.

pub mod agent_kit;
pub(crate) mod agent_policy;
pub mod api;
pub(crate) mod backends;
pub mod cli;
pub mod commands;
pub mod config;
pub mod ctx;
pub mod i18n;
pub mod logging;
pub(crate) mod operation_journal;
#[doc(hidden)]
pub mod operation_lock;
pub mod platform;
pub(crate) mod run_profile;
pub mod sandboxes;
pub mod skills;
pub mod state;
pub(crate) mod store_lock;
pub mod ui;
pub(crate) mod workspace;

pub(crate) mod buildfile;
pub(crate) mod compose;
pub(crate) mod confirmation;
pub(crate) mod delegation;
pub(crate) mod delegation_bridge;
pub(crate) mod delegation_policy;
pub(crate) mod envfile;
pub(crate) mod fsx;
pub(crate) mod guest_transport;
pub(crate) mod isolated_network;
pub(crate) mod mounts;
pub(crate) mod net;
pub(crate) mod network_policy;
pub(crate) mod oauth;
pub(crate) mod os_entropy;
pub(crate) mod provision;
pub(crate) mod sandbox_broker;
pub(crate) mod sandbox_runtime;
pub(crate) mod sandbox_session;
pub(crate) mod sanitize;
pub(crate) mod secret_provider;
pub(crate) mod secrets;
pub(crate) mod security;
pub(crate) mod ssh;
pub(crate) mod sshconfig;

#[cfg(test)]
pub(crate) mod testutil;

#[cfg(test)]
mod windows_private_journal;
#[cfg(test)]
mod windows_run_record;

#[cfg(test)]
#[path = "commands/doctor/windows_state/vault_envelope.rs"]
mod windows_vault_envelope;

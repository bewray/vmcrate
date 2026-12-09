//! vmcrate — sandboxed VM manager for AI agents (public API root).
//!
//! Layering follows the gogpu/wgpu principle: "If implementation CAN be
//! hidden — it MUST be hidden." This crate root is the public API surface:
//! `api` (backend-agnostic VM operations), `backends` (the HAL trait plus the
//! backend implementations, which are not part of the external API), and the
//! command-plane modules the binary drives. Implementation details live in
//! `pub(crate)` modules and stay out of the public API.

pub mod api;
pub mod backends;
pub mod cli;
pub mod commands;
pub mod config;
pub mod ctx;
pub mod i18n;
pub mod logging;
pub mod platform;
pub mod state;
pub mod ui;

pub(crate) mod buildfile;
pub(crate) mod compose;
pub(crate) mod envfile;
pub(crate) mod fsx;
pub(crate) mod mounts;
pub(crate) mod net;
pub(crate) mod oauth;
pub(crate) mod provision;
pub(crate) mod sanitize;
pub(crate) mod secrets;
pub(crate) mod security;
pub(crate) mod ssh;
pub(crate) mod sshconfig;

#[cfg(test)]
pub(crate) mod testutil;

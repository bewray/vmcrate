//! Read-only, bounded status and journal observation for one named VM.
//!
//! This is deliberately not reconciliation: it does not infer process
//! ownership from PID markers and never changes host or backend state.

use crate::ctx::Ctx;
use crate::operation_journal::{self, JournalObservation};
use anyhow::Result;

pub fn run(ctx: &Ctx, raw_name: &str) -> Result<i32> {
    let name = ctx.normalize_name(raw_name)?;
    println!("vm: {name}");
    // This is a bounded read-only snapshot for the explicitly named VM. A
    // prepared record can describe a live or interrupted command; never infer
    // which from PID markers or try to reconcile it here.
    let operation = operation_journal::read_for_vm(&ctx.state, &name);

    // Do not expose metadata contents or parse errors: `.conf` can include
    // credentials, and even an invalid BACKEND value is untrusted input.
    let metadata = match ctx.state.read_conf(&name) {
        Ok(_) => "readable",
        Err(_) => {
            return Ok(report(
                "unavailable",
                "unresolved",
                "unknown",
                "unhealthy (metadata_unavailable)",
                &operation,
            ));
        }
    };

    let cfg = match ctx.config_for_vm(&name) {
        Ok(cfg) => cfg,
        Err(_) => {
            return Ok(report(
                metadata,
                "unresolved",
                "unknown",
                "unhealthy (backend_metadata_invalid)",
                &operation,
            ));
        }
    };
    let backend = cfg.backend.as_conf();

    if crate::api::require_backend(&cfg).is_err() {
        return Ok(report(
            metadata,
            backend,
            "unknown",
            "unhealthy (backend_unavailable)",
            &operation,
        ));
    }

    let timeout = match crate::api::backend_query_timeout() {
        Ok(timeout) => timeout,
        Err(_) => {
            return Ok(report(
                metadata,
                backend,
                "unknown",
                "unhealthy (query_timeout_invalid)",
                &operation,
            ));
        }
    };

    match crate::api::vm_state_checked_timeout(&cfg, &name, timeout) {
        Ok(Some(state)) if state == "running" || state == "stopped" => {
            Ok(report(metadata, backend, &state, "healthy", &operation))
        }
        Ok(None) => Ok(report(
            metadata,
            backend,
            "missing",
            "unhealthy (backend_entry_missing)",
            &operation,
        )),
        Ok(Some(_)) => {
            // State strings come from an external backend. Report a bounded
            // category rather than echoing arbitrary output to the terminal.
            Ok(report(
                metadata,
                backend,
                "unknown",
                "unhealthy (backend_state_unrecognized)",
                &operation,
            ))
        }
        Err(_) => {
            // Keep backend stderr and metadata out of the diagnostic. The
            // checked API preserves the distinction internally; doctor
            // reports a generic probe failure rather than calling it absent.
            Ok(report(
                metadata,
                backend,
                "unknown",
                "unhealthy (backend_query_failed_or_timed_out)",
                &operation,
            ))
        }
    }
}

fn report(
    metadata: &str,
    backend: &str,
    state: &str,
    backend_result: &str,
    operation: &JournalObservation,
) -> i32 {
    println!("metadata: {metadata}");
    println!("backend: {backend}");
    println!("state: {state}");
    println!("backend_result: {backend_result}");
    let (operation_label, operation_reason) = match operation {
        JournalObservation::Clean => ("clean", None),
        JournalObservation::Unfinished => (
            "unfinished_intent_observed",
            Some("unfinished_intent_observed"),
        ),
        JournalObservation::Invalid => ("invalid", Some("journal_invalid")),
        JournalObservation::Unavailable => ("unavailable", Some("journal_unavailable")),
    };
    println!("operation: {operation_label}");

    if backend_result == "healthy" {
        if let Some(reason) = operation_reason {
            println!("result: unhealthy ({reason})");
            return 1;
        }
        println!("result: healthy");
        0
    } else {
        println!("result: {backend_result}");
        1
    }
}

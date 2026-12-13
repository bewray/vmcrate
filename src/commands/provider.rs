//! Host-only provider configuration. Credential values arrive only on stdin.

use crate::cli::ProviderAction;
use crate::ctx::Ctx;
use crate::sandbox_broker::{ProviderConfig, ProviderKind, ProviderStore};
use anyhow::{Result, bail};
use std::io::{IsTerminal, Read};

const MAX_STDIN_CREDENTIAL: usize = 16 * 1024;

/// Configure or inspect host-side model providers.
pub fn run(ctx: &Ctx, action: ProviderAction) -> Result<i32> {
    match action {
        ProviderAction::Set {
            name,
            kind,
            model,
            port,
        } => {
            let (provider_kind, credential) = match kind.as_str() {
                "openai" if port.is_none() => (ProviderKind::OpenAi, read_credential_stdin()?),
                "openai" => bail!("--port is only valid with --kind local"),
                "local" => {
                    let port =
                        port.ok_or_else(|| anyhow::anyhow!("--kind local requires --port"))?;
                    (ProviderKind::LocalResponses { port }, Vec::new())
                }
                _ => bail!("unsupported provider kind '{kind}'; choose openai or local"),
            };
            let store = ProviderStore::new(ctx.cfg.state_dir.clone())?;
            store.configure(
                &name,
                ProviderConfig {
                    kind: provider_kind,
                    model,
                    max_output_tokens: 8192,
                },
                &credential,
            )?;
            println!("provider '{name}' configured; credential values are never displayed");
            Ok(0)
        }
        ProviderAction::List => {
            let store = ProviderStore::new(ctx.cfg.state_dir.clone())?;
            for provider in store.list()? {
                let kind = match provider.kind {
                    ProviderKind::OpenAi => "openai".to_owned(),
                    ProviderKind::LocalResponses { port } => format!("local:{port}"),
                };
                println!(
                    "{}\t{}\t{}\tcredential={}",
                    provider.id,
                    kind,
                    provider.model,
                    if provider.credential_present {
                        "present"
                    } else {
                        "absent"
                    }
                );
            }
            Ok(0)
        }
        ProviderAction::Rm { name } => {
            let store = ProviderStore::new(ctx.cfg.state_dir.clone())?;
            store.remove(&name)?;
            println!("provider '{name}' removed");
            Ok(0)
        }
    }
}

fn read_credential_stdin() -> Result<Vec<u8>> {
    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        bail!(
            "OpenAI key input must come from a pipe or redirected file; pass it on stdin (the key is never accepted in argv)"
        );
    }
    read_credential(&mut stdin.lock(), false)
}

fn read_credential(input: &mut impl Read, is_terminal: bool) -> Result<Vec<u8>> {
    if is_terminal {
        bail!("provider key input must not be a terminal");
    }
    let mut bytes = Vec::new();
    input
        .take((MAX_STDIN_CREDENTIAL + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_STDIN_CREDENTIAL {
        bail!("provider key input exceeds the 16 KiB limit");
    }
    while matches!(bytes.last(), Some(b'\n' | b'\r')) {
        bytes.pop();
    }
    if !(16..=4096).contains(&bytes.len()) || bytes.iter().any(|byte| !byte.is_ascii_graphic()) {
        bail!(
            "provider key must be 16–4096 printable ASCII bytes; control characters and whitespace are not allowed"
        );
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn credential_reader_trims_only_final_line_endings() {
        let mut input = Cursor::new(b"sk-test-key-value-123456\r\n".to_vec());
        assert_eq!(
            read_credential(&mut input, false).unwrap(),
            b"sk-test-key-value-123456"
        );
    }

    #[test]
    fn credential_reader_rejects_tty_empty_control_and_oversized_input() {
        assert!(
            read_credential(&mut Cursor::new(b"sk-test-key-value-123456".to_vec()), true).is_err()
        );
        assert!(read_credential(&mut Cursor::new(Vec::new()), false).is_err());
        assert!(
            read_credential(
                &mut Cursor::new(b"sk-test-key-value-12345\nmore".to_vec()),
                false
            )
            .is_err()
        );
        assert!(
            read_credential(
                &mut Cursor::new(vec![b'x'; MAX_STDIN_CREDENTIAL + 1]),
                false
            )
            .is_err()
        );
    }
}

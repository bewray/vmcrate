//! Bounded pure projection for the explicit Windows SSH preview.

use std::io;
use std::net::IpAddr;

use super::{BEGIN_PREFIX, END_PREFIX, block_text, edit_managed_block};

pub(crate) const MAX_CONFIG_BYTES: usize = 256 * 1024;
pub(crate) const MAX_RECORD_BYTES: usize = 64 * 1024;

pub(crate) struct PreviewInput<'a> {
    vm: &'a str,
    root: String,
}

fn refuse(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, reason)
}

impl<'a> PreviewInput<'a> {
    pub(crate) fn check(vm: &'a str, root: &str) -> io::Result<Self> {
        crate::security::check_vm_name(vm).map_err(|_| refuse("invalid exact VM name"))?;
        // Portable subset safe to interpolate inside double quotes in OpenSSH:
        // no percent tokens, expansion braces, control characters, or quotes.
        let path = root.as_bytes();
        if path.len() > 240
            || !matches!(path, [drive, b':', b'/' | b'\\', _, ..] if drive.is_ascii_alphabetic())
        {
            return Err(refuse(
                "state path is outside the supported SSH path syntax",
            ));
        }
        if !root[3..].split(['/', '\\']).all(|child| {
            !child.is_empty()
                && !child.ends_with([' ', '.'])
                && child
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'_' | b'-' | b'.'))
        }) {
            return Err(refuse(
                "state path is outside the supported SSH path syntax",
            ));
        }
        Ok(Self {
            vm,
            root: root.replace('\\', "/"),
        })
    }

    fn checked_entry(&self, ip: &str, user: &str) -> io::Result<String> {
        let ip = ip
            .parse::<IpAddr>()
            .map_err(|_| refuse("VM IP must be numeric"))?;
        crate::security::check_ssh_user(user).map_err(|_| refuse("invalid VM SSH user"))?;
        Ok(format!(
            "Host {}\n    HostName {ip}\n    User {user}\n    IdentityFile \"{}/id_ed25519_sandbox\"\n    IdentitiesOnly yes\n    HostKeyAlias {}\n    StrictHostKeyChecking yes\n    UserKnownHostsFile \"{}/ssh_known_hosts\"",
            self.vm, self.root, self.vm, self.root,
        ))
    }

    pub(crate) fn render(&self, existing: &[u8], record: &[u8]) -> io::Result<String> {
        if existing.len() > MAX_CONFIG_BYTES || record.len() > MAX_RECORD_BYTES {
            return Err(refuse("SSH preview input exceeds the byte limit"));
        }
        let config =
            std::str::from_utf8(existing).map_err(|_| refuse("SSH config is not UTF-8"))?;
        let record = std::str::from_utf8(record).map_err(|_| refuse("VM record is not UTF-8"))?;
        if config.contains('\0') || record.contains('\0') {
            return Err(refuse("SSH preview input contains a NUL byte"));
        }
        let entry = self.entry_from_record(record)?;
        let checked_config = self.check_managed_slot(config)?;
        let next = edit_managed_block(Some(config), std::slice::from_ref(&entry))
            .map_err(|_| refuse("SSH managed block cannot be safely previewed"))?
            .ok_or_else(|| refuse("SSH config preview produced no candidate"))?;
        if next.len() > MAX_CONFIG_BYTES {
            return Err(refuse("SSH preview candidate exceeds the byte limit"));
        }
        let status = if next == config {
            "unchanged"
        } else {
            checked_config
        };
        Ok(format!(
            "# Read-only preview ({status}); no application and no SSH session.\n# This snippet requests strict host-key checking. Key files, other trust sources, and effective OpenSSH options were not verified.\n# Existing rules and Includes may take precedence.\n{}\n",
            block_text(&[entry]),
        ))
    }

    fn entry_from_record(&self, record: &str) -> io::Result<String> {
        let mut ip = None;
        let mut user = None;
        for (key, value) in record.lines().filter_map(|line| line.split_once('=')) {
            let field = match key.trim() {
                "IP" => &mut ip,
                "SSH_USER" => &mut user,
                _ => continue, // Host record may contain secret-only fields; never echo them.
            };
            if field.replace(value).is_some() {
                return Err(refuse("VM record has repeated SSH fields"));
            }
        }
        self.checked_entry(
            ip.filter(|value| !value.is_empty())
                .ok_or_else(|| refuse("the named VM record has no IP"))?,
            user.unwrap_or("admin"),
        )
    }

    fn check_managed_slot(&self, config: &str) -> io::Result<&'static str> {
        let all_lines: Vec<_> = config.lines().collect();
        let mut begin = None;
        let mut end = None;
        for (index, line) in all_lines.iter().enumerate() {
            let marker = if line.starts_with(BEGIN_PREFIX) {
                Some(&mut begin)
            } else if line.starts_with(END_PREFIX) {
                Some(&mut end)
            } else {
                None
            };
            if marker.is_some_and(|seen| seen.replace(index).is_some()) {
                return Err(refuse("SSH config has multiple managed block markers"));
            }
        }
        let (begin, end) = match (begin, end) {
            (None, None) => return Ok("append one managed alias"),
            (Some(begin), Some(end)) if begin < end => (begin, end),
            _ => return Err(refuse("SSH config managed block markers are not paired")),
        };

        let previous = &all_lines[begin..=end];
        let unsupported = || refuse("existing block is not a single canonical alias for this VM");
        let [_, _, host, user, ..] = previous else {
            return Err(unsupported());
        };
        if previous.len() != 10 {
            return Err(unsupported());
        }
        let input_ip = host.strip_prefix("    HostName ").ok_or_else(unsupported)?;
        let input_user = user.strip_prefix("    User ").ok_or_else(unsupported)?;
        let verified_entry = self
            .checked_entry(input_ip, input_user)
            .map_err(|_| unsupported())?;
        if !block_text(&[verified_entry])
            .lines()
            .eq(previous.iter().copied())
        {
            return Err(unsupported());
        }
        Ok("replace one managed alias")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: &str = r"C:\private state\Vmcrate";

    #[test]
    fn preview_only_exposes_validated_generated_fields() {
        let request = PreviewInput::check("guest", ROOT).unwrap();
        let config = b"Hostname original.invalid\r\nProxyCommand sensitive-command";
        let record = b"IP=2001:db8::1\r\nSSH_USER=admin\r\nPASSWORD=hidden-value\r\n";
        let output = request.render(config, record).unwrap();
        assert!(output.contains("append one managed alias"));
        assert!(output.contains("Host guest\n    HostName 2001:db8::1"));
        assert!(output.contains("IdentityFile \"C:/private state/Vmcrate/id_ed25519_sandbox\""));
        assert!(output.contains("UserKnownHostsFile \"C:/private state/Vmcrate/ssh_known_hosts\""));
        assert!(output.contains("StrictHostKeyChecking yes"));
        assert!(output.contains("requests strict host-key checking"));
        assert!(output.contains("other trust sources"));
        assert!(output.contains("Includes may take precedence"));
        assert!(!output.contains("pre-pinned"));
        assert!(output.contains("IdentitiesOnly yes"));
        for sensitive in ["original.invalid", "sensitive-command", "hidden-value"] {
            assert!(!output.contains(sensitive));
        }
    }

    #[test]
    fn same_canonical_alias_can_be_previewed_but_other_blocks_refuse() {
        let request = PreviewInput::check("guest", ROOT).unwrap();
        let prior = format!(
            "{}\n",
            block_text(&[request.checked_entry("192.0.2.1", "admin").unwrap()])
        );
        let record = b"IP=192.0.2.1\n";
        assert!(
            request
                .render(prior.as_bytes(), record)
                .unwrap()
                .contains("unchanged")
        );
        assert!(
            request
                .render(prior.as_bytes(), b"IP=192.0.2.2")
                .unwrap()
                .contains("replace one managed alias")
        );
        for existing in [
            prior.replace("Host guest", "Host foreign"),
            prior.replace("    User admin", "    User admin\n    ProxyCommand ignored"),
            format!("{prior}{prior}"),
            prior.replace(END_PREFIX, ""),
            prior.replace("C:/private state", "D:/other state"),
        ] {
            assert!(request.render(existing.as_bytes(), record).is_err());
        }
    }

    #[test]
    fn malformed_or_ambiguous_inputs_refuse_without_echo() {
        for path in [
            r"C:\state\%u",
            r"C:\state\",
            r"C:state",
            r"\\server\state",
            r"C:\state\..",
            r"C:\state\${USER}",
            "C:/state/\"quote",
        ] {
            assert!(PreviewInput::check("guest", path).is_err(), "{path:?}");
        }
        for vm in ["a*/*", "negative\noption", "-option", "..", "wild?"] {
            assert!(PreviewInput::check(vm, ROOT).is_err());
        }
        let request = PreviewInput::check("guest", ROOT).unwrap();
        for record in [
            "PASSWORD=do-not-print",
            "IP=entry.invalid",
            "IP=192.0.2.1\nIP=192.0.2.2",
            "IP=192.0.2.1\nSSH_USER=admin\n SSH_USER=admin",
            "IP=192.0.2.1\nSSH_USER=bad user",
            "IP=fe80::1%sensitive",
            "IP=192.0.2.1\0",
        ] {
            let error = request.render(b"", record.as_bytes()).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            assert!(!error.to_string().contains("do-not-print"));
            assert!(!error.to_string().contains("sensitive"));
        }
        assert!(request.render(b"\xff", b"IP=192.0.2.1").is_err());
        assert!(
            request
                .render(&vec![b'x'; MAX_CONFIG_BYTES + 1], b"IP=192.0.2.1")
                .is_err()
        );
        assert!(
            request
                .render(b"", &vec![b'x'; MAX_RECORD_BYTES + 1])
                .is_err()
        );
    }
}

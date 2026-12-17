//! A fixed read-only NTFS capability for an explicitly requested OpenSSH preview.

use super::*;
use crate::sshconfig::windows_preview::{MAX_CONFIG_BYTES, MAX_RECORD_BYTES, PreviewInput};
use private_child::{file_evidence::regular_single_link_identity, verify_private_parent};
use std::io::Read;
use windows_sys::Wdk::Storage::FileSystem::FILE_NON_DIRECTORY_FILE;
use windows_sys::Win32::Storage::FileSystem::FILE_GENERIC_READ;

pub(in crate::commands::doctor) fn preview_ssh_config(
    home: &Path,
    state: &Path,
    vm: &str,
) -> io::Result<String> {
    let input = PreviewInput::check(
        vm,
        state
            .to_str()
            .ok_or_else(|| unsupported("state path is not in the supported SSH path syntax"))?,
    )?;
    let home_path = parse_explicit_dos(home)?;
    let state_path = parse_explicit_dos(state)?;
    if home_path.children.is_empty() || state_path.children.is_empty() {
        return Err(unsupported(
            "SSH preview requires explicit non-root private directories",
        ));
    }
    let user = process_user().map_err(|e| redact(e, "SSH preview owner could not be verified"))?;
    let home = PrivateAuthority::open(home_path)
        .map_err(|e| redact(e, "SSH preview home could not be verified"))?;
    let ssh = home
        .open_ssh(&user)
        .map_err(|e| redact(e, "SSH preview .ssh could not be verified"))?;
    let state = PrivateAuthority::open(state_path)
        .map_err(|e| redact(e, "SSH preview state root could not be verified"))?;

    let config = HeldInput::open(&ssh, "config", MAX_CONFIG_BYTES, &user)
        .map_err(|e| redact(e, "SSH preview private config could not be read"))?;
    let record = HeldInput::open(&state, &format!("{vm}.conf"), MAX_RECORD_BYTES, &user)
        .map_err(|e| redact(e, "SSH preview private VM record could not be read"))?;
    let preview = input.render(&config.bytes, &record.bytes)?;
    config
        .recheck(&user)
        .map_err(|e| redact(e, "SSH preview config proof changed"))?;
    record
        .recheck(&user)
        .map_err(|e| redact(e, "SSH preview VM record proof changed"))?;
    Ok(preview)
}

fn redact(error: io::Error, message: &'static str) -> io::Error {
    io::Error::new(error.kind(), message)
}

trait DirectoryProof {
    fn current(&self, user: &ProcessUser) -> io::Result<&HeldDirectory>;
}

struct PrivateAuthority(VerifiedPrivateDirectory);

impl PrivateAuthority {
    fn open(path: ExplicitDosPath) -> io::Result<Self> {
        let walk = HeldWalk::open(path)?;
        let checked = VerifiedPrivateDirectory::verify(walk)
            .map_err(|_| unsupported("private preview directory proof unavailable"))?;
        Ok(Self(checked))
    }

    fn open_ssh(&self, user: &ProcessUser) -> io::Result<HeldSsh<'_>> {
        let dir = self.current(user)?;
        let name = OrdinaryChild(".ssh".encode_utf16().collect());
        let ssh = HeldSsh {
            home: self,
            directory: open_directory(
                DirectoryName::Child {
                    parent: dir,
                    name: &name,
                },
                READ_CONTROL,
            )?,
        };
        ssh.current(user)?;
        Ok(ssh)
    }
}

impl DirectoryProof for PrivateAuthority {
    fn current(&self, user: &ProcessUser) -> io::Result<&HeldDirectory> {
        verify_private_parent(&self.0, user)
    }
}

struct HeldSsh<'home> {
    home: &'home PrivateAuthority,
    directory: HeldDirectory,
}

impl DirectoryProof for HeldSsh<'_> {
    fn current(&self, user: &ProcessUser) -> io::Result<&HeldDirectory> {
        let home = self.home.current(user)?;
        let ssh = &self.directory;
        if self
            .home
            .0
            .walk
            .directories
            .iter()
            .any(|directory| directory.identity == ssh.identity)
            || !is_ordinary_directory(&ssh.handle)?
            || directory_identity(&ssh.handle)? != ssh.identity
            || !same_location(home, &ssh.handle, &ssh.identity, ".ssh")?
            || private_snapshot(ssh, user).is_err()
        {
            return Err(unsupported("held .ssh directory is unverified"));
        }
        Ok(ssh)
    }
}

struct HeldInput<'directory> {
    directory: &'directory dyn DirectoryProof,
    file: File,
    leaf: String,
    identity: DirectoryIdentity,
    bytes: Vec<u8>,
    length: usize,
}

impl<'directory> HeldInput<'directory> {
    fn open(
        directory: &'directory dyn DirectoryProof,
        leaf: &str,
        cap: usize,
        user: &ProcessUser,
    ) -> io::Result<Self> {
        let parent = directory.current(user)?;
        let mut file = open_read_only(parent, leaf)?;
        let (identity, length) = prove_file(directory, &file, leaf, cap, user)?;
        let mut bytes = Vec::with_capacity(length);
        file.by_ref()
            .take((cap + 1) as u64)
            .read_to_end(&mut bytes)?;
        let held = Self {
            directory,
            file,
            leaf: leaf.to_owned(),
            identity,
            bytes,
            length,
        };
        held.recheck(user)?;
        Ok(held)
    }

    fn recheck(&self, user: &ProcessUser) -> io::Result<()> {
        let (id, length) = prove_file(self.directory, &self.file, &self.leaf, self.length, user)?;
        if id != self.identity || length != self.length || self.bytes.len() != self.length {
            return Err(unsupported(
                "private preview input identity or length changed",
            ));
        }
        Ok(())
    }
}

fn same_location(
    parent: &HeldDirectory,
    file: &File,
    id: &DirectoryIdentity,
    leaf: &str,
) -> io::Result<bool> {
    let mut expected = held_name(parent, VOLUME_NAME_NT)?;
    expected.push(u16::from(b'\\'));
    expected.extend(leaf.encode_utf16());
    Ok(id.volume_serial == parent.identity.volume_serial
        && *id != parent.identity
        && held_file_name(file, VOLUME_NAME_NT)? == expected
        && volume_guid_prefix(&held_file_name(file, VOLUME_NAME_GUID)?)?
            == volume_guid_prefix(&held_name(parent, VOLUME_NAME_GUID)?)?)
}

fn prove_file(
    authority: &dyn DirectoryProof,
    file: &File,
    leaf: &str,
    cap: usize,
    user: &ProcessUser,
) -> io::Result<(DirectoryIdentity, usize)> {
    let parent = authority.current(user)?;
    let size = file.metadata()?.len();
    if size > cap as u64 {
        return Err(unsupported("preview expects a bounded private file"));
    }
    let id = regular_single_link_identity(file, size)?;
    if !same_location(parent, file, &id, leaf)?
        || private_file_snapshot(file, user).is_err()
        || regular_single_link_identity(file, size)? != id
    {
        return Err(unsupported(
            "preview file identity or private ACL could not be verified",
        ));
    }
    Ok((id, size as usize))
}

fn open_read_only(directory: &HeldDirectory, leaf: &str) -> io::Result<File> {
    // Only fixed config or a validated VM token plus .conf can reach this.
    let mut wide: Vec<_> = leaf.encode_utf16().collect();
    let length = (wide.len() * size_of::<u16>()) as u16;
    let name = UNICODE_STRING {
        Length: length,
        MaximumLength: length,
        Buffer: wide.as_mut_ptr(),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: directory.handle.as_raw_handle(),
        ObjectName: &name,
        Attributes: OBJ_DONT_REPARSE,
        SecurityDescriptor: null(),
        SecurityQualityOfService: null(),
    };
    let mut raw = null_mut();
    let mut receipt = IO_STATUS_BLOCK::default();
    // SAFETY: validated bounded single-component name under the live directory,
    // and aligned synchronous outputs. OPEN cannot create or truncate.
    let status = unsafe {
        NtCreateFile(
            &mut raw,
            FILE_GENERIC_READ | SYNCHRONIZE,
            &attributes,
            &mut receipt,
            null(),
            0,
            FILE_SHARE_READ,
            FILE_OPEN,
            FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
            null(),
            0,
        )
    };
    if status < 0 {
        // SAFETY: value-only conversion of a native error result.
        return Err(io::Error::from_raw_os_error(unsafe {
            RtlNtStatusToDosError(status) as i32
        }));
    }
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return Err(unsupported("missing held preview file"));
    }
    // SAFETY: successful open transfers ownership of the non-null handle.
    let file = unsafe { File::from_raw_handle(raw) };
    if status != STATUS_SUCCESS || receipt.Information != FILE_OPENED as usize {
        return Err(unsupported(
            "native preview open did not confirm FILE_OPENED",
        ));
    }
    Ok(file)
}

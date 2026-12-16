# Windows journal directory probe (diagnostic only)

Compare native observations against vmcrate `13647b09`: the existing six journal
failures follow the ordinary-file sync and atomic rename, at bare
`File::open(parent)` with Windows error 5. A failure at that stage is not evidence
that the bytes were never published. This patch does not call or alter the
production journal.

On an ordinary Windows user account, run the dedicated integration target only:

    cargo test --locked --test windows_journal_directory_probe -- --exact --nocapture journal_directory_open_and_flush_are_distinct_observations

Set a short outer CI watchdog. The test exclusively creates a scratch directory
under the process temp path and cleans up its own two names. It does not use a
raw disk/volume, backup privileges, administrator access, or user data. It checks
the control file and ordinary directory-open flag, then prints one structured
receipt with distinct open/flush outcomes (`ok`, `error` with raw Win32 code, or
`not_run`). A failed or unrun native test is not evidence. A successful test
only confirms the observed host behavior in this fixture.

- [Obtaining a handle to a directory](https://learn.microsoft.com/en-us/windows/win32/fileio/obtaining-a-handle-to-a-directory)
  and [CreateFileW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew)
  specify `FILE_FLAG_BACKUP_SEMANTICS` for a directory handle. The flag is not
  a synchronization promise or an automatic privilege elevation.
- [FlushFileBuffers](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-flushfilebuffers)
  specifies `GENERIC_WRITE` for a file handle; its separately documented
  volume-wide flush requires an administrative handle. Read-only open
  success does not satisfy that precondition. This test also observes a
  read/write directory handle, without expecting any particular flush result.
- [MoveFileExW](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-movefileexw)
  documents its write-through flag, explicitly defining the flush at the end
  of a copy/delete move. That does not establish a parent/ancestor directory
  durability recipe for a same-volume rename in this journal.

Even when a directory flush returns success, this is not a proof that a rename
survives power loss on this or other filesystems. Keep strict production sync
requirements unchanged and report Windows durable journal publication as
**not verified**. If an operation has already renamed a record but opening or
flushing the parent fails, the record may be visible; do not claim it was
rolled back or safe to retry blindly.

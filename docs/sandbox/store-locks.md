# Host secret and OAuth store locks

Host-side secret and OAuth file operations use short, cross-process advisory
locks under `$STATE_DIR/store-locks/`. Files are named from hexadecimal
encodings of the VM, key scope, and OAuth provider, so arbitrary input cannot
escape the directory or alias another name. The directory must be a real
`0700` directory; lock files must be regular `0600` files. Lock files remain
on disk permanently because removing a locked file could let another process
lock a different inode. Process exit releases the kernel lock.

`VMCRATE_STORE_LOCK_TIMEOUT_SECONDS` sets the acquisition deadline (default
30 seconds, maximum 3600; `0` makes one immediate attempt). A timeout is an
error for mutating commands and explicit secret/OAuth listing commands. The
`info` summary reports a store as unavailable rather than presenting an
empty store when lock acquisition or inspection fails.

Secret writes, removals, and listings serialize per VM. OAuth token reads,
writes, migrations, removals, and provider listings serialize per VM/provider.
The lock protects host file operations only. No lock is held while reading
secret input, opening a browser, calling a token or revocation endpoint, or
using SSH/SCP. Guest delivery is not an atomic transaction with host storage:
a concurrent host change can leave a guest copy stale until another push or
wipe. These locks do not add lifecycle admission or serialize guest state.

## OAuth refresh claims

Token JSON remains flat and accepts older files. The first locked read of a
legacy file writes `_vmcrate_store_version`, a random authorization ID, and a
revision into the same atomic token file. Unsupported or partial metadata
fails closed. A completed login creates a fresh authorization ID and revision
zero, even if it replaces an existing login.
An in-flight browser login is not canceled by logout or another login; the
login whose browser flow completes last writes the current local authorization.
Cancel the waiting CLI flow to abandon it, or log out again after it completes.

Before a refresh request, vmcrate writes a random refresh claim while holding
the provider lock, then releases the lock for the HTTP request. Only one
process can own a claim for an authorization. Success commits only if the
authorization ID, revision, and claim still match; it increments the revision
and clears the claim. A provider error clears only the matching claim. Logout
performs best-effort provider revocation outside the lock and then removes the
local file only if the same authorization ID remains. Logout guarantees local
removal of that authorization, not provider-side revocation. A concurrent
replacement login is kept, and a late refresh cannot recreate a removed
authorization. If refresh and logout overlap, a provider may issue a rotated
token after logout's revocation request; vmcrate discards that late response
rather than storing or pushing it. Provider token-family behavior is outside
this local store guarantee.

Atomic rename prevents partial JSON files; it does not promise power-loss
durability.

Claims have no automatic timeout. A process may be paused while its provider
request is in flight, and a second request could rotate the same refresh token
before the first request resumes; a local timeout cannot fence the paused
request at the provider. If a process exits after recording a claim, refresh
remains blocked until logout followed by login creates a new authorization.
This policy avoids silently issuing competing refresh requests, but does not
provide provider-side transaction guarantees. Older vmcrate versions and
external tools do not honor these locks or metadata.

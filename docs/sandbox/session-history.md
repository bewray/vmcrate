# Agent run history

`vmcrate runs` reads the private records written under the vmcrate state
directory. `list --json` and `inspect NAME --json` emit schema-versioned,
redacted metadata. The output includes run identity and provenance fields, but
omits provider configuration fingerprints and all credential, token, and
secret fields. `export NAME --out FILE` writes the same redacted view with
mode `0600`; an existing destination is refused unless `--force` is supplied.

`archive NAME` marks a stopped or failed record archived. Archived records are
hidden from the default list and included by `list --all`; inspect and export
continue to work. Archiving does not delete the VM, workspace, or record.

`delete NAME` removes only the run record. It refuses while vmcrate VM metadata
or a backend VM with that name exists. `delete NAME --force` bypasses that
existence check and still removes only the record; it never removes the VM or
workspace. VM lifecycle and workspace cleanup remain separate operations.

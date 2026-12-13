# Built-in skills

vmcrate includes two small, versioned instruction bundles: `code-review` and `test-runner`. List them with `vmcrate skills list`; inspect their metadata and contents with `vmcrate skills show NAME`. JSON output is available with `--json`.

Attach up to eight distinct bundles to a run with repeatable `--skill NAME`. For example: `vmcrate run --agent opencode --workspace . --name review --skill code-review --skill test-runner`. Skills are resolved and validated before any VM operation, and `run --plan` reports each selected ID, version, and SHA-256 tree hash.

The hash is calculated over files in sorted relative path order, including path length, path bytes, file length, and file bytes. Catalog validation rejects symlinks, non-regular files, path traversal, empty bundles, more than 32 files, files over 64 KiB, or bundles over 256 KiB. Built-ins are read locally from the installed bundle; no remote registry or fetch is used.

A skill is plain text guidance. Hashing identifies the bundled bytes but does not establish that their instructions are safe or truthful. Review skill content as you would other instructions supplied to an agent. Selected files are copied into the guest under `/home/admin/.vmcrate/skills/<id>/` with private permissions before the agent starts. No memory store or cross-run memory is created or implied; memory remains deferred.

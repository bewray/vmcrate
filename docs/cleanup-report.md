# Cleanup report

Date: 2026-12-10

## Completed

- Moved the ignored `tmp/` directory intact to `/Users/zvladimir/Dev/Infra/tartctl-tmp-archive-20261210` after confirming that the destination did not already exist. The archive contains 70 files and is approximately 10 MB. No files were overwritten or selectively removed.
- Added public repository guidance in `AGENTS.md` while preserving the complete existing OpenWiki instruction block.
- Added `docs/project-conventions.md` and `docs/implementation-plan.md` to capture cross-project conventions, the verified backend baseline, the command/capability matrix, implementation phases, and current unknowns.

## Preserved

- Existing modified source, tests, and documentation were not edited as part of cleanup.
- `wiki/` and generated `openwiki/` were not edited or deleted.
- The `tmp/` research data, scripts, logs, and captures were archived rather than deleted. The report intentionally includes no contents from those files.
- No commits were created.

## Validation

- Confirmed the archive destination was absent before the move.
- Counted 70 files before and after the move; measured the source at approximately 10 MB.
- Confirmed `tmp/` no longer exists at the repository root.


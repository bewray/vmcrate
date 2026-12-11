<!-- OPENWIKI:START -->

## OpenWiki

This repository has a generated `openwiki/` evidence index. It is optional just-in-time context, not required startup reading.

- Do not enumerate, preload, or search wikis at task start. Use retrieval when the user asks for it, when unfamiliar architecture or dependency behavior materially affects the task, or when source inspection leaves an important uncertainty. Stop once the question is grounded.
- When those conditions apply and OpenWiki retrieval tools are available, use `openwiki_search` for just-in-time context and `openwiki_read` for the relevant complete sections. If search returns `workspace_required`, ask which listed workspace to use and retry with its ID.
- Use `openwiki_list_workspaces` or `openwiki_list_wikis` when workspace membership itself needs to be discovered.
- If the retrieval tools are unavailable, read `openwiki/quickstart.md` and follow its links to the relevant pages.
- Treat source code and tests as authoritative. A brief's unknowns and review items are verification gaps, not automatic requirements.
- Prefer the narrowest quiet validation that proves the changed behavior. Preserve complete failure output.

Use the repository's documented maintenance process to refresh generated pages after source changes. Check its configuration and completed runs before relying on automatic updates. Do not hand-edit generated OpenWiki pages unless explicitly asked; prefer updating source code/docs and letting OpenWiki regenerate.

<!-- OPENWIKI:END -->

## Project guidance

This file is the public, repository-level guide for contributors and coding agents. Keep durable project decisions here or in the linked documentation; do not add machine-specific paths, private credentials, or chat-only instructions.

- Read the relevant source, tests, and existing project documentation before changing behavior. Source code and tests define current behavior; plans and generated evidence are context, not proof that a feature exists.
- Preserve existing user changes. Inspect `git status` before editing, keep changes scoped to the task, and do not reset, overwrite, or delete untracked files without a clear reason and an explicit recovery path.
- Keep platform, guest OS, and hypervisor backend as separate concepts. Backend-specific capabilities must be checked before creating or mutating a VM; unsupported features should fail clearly.
- Keep CLI help, English and Russian user documentation, examples, and tests aligned when a user-visible command or behavior changes. Prefer one canonical spelling and document aliases where they exist.
- Use the repository's formatter and established naming/layout conventions. Make the narrowest change that solves the task and avoid unrelated cleanup.
- Validate only what the task calls for, using the narrowest useful check. Do not claim that a mocked test proves behavior on a real hypervisor; label platform checks that were not run.
- Treat ignored temporary directories and generated output as potentially valuable until their contents and provenance are understood. Archive or remove them only when their disposability is established, and record cleanup actions when they affect the workspace.
- Update generated OpenWiki evidence through the documented maintenance workflow after source changes; never hand-edit generated pages unless explicitly requested.

For project-wide conventions and the planned backend work, see [docs/project-conventions.md](docs/project-conventions.md) and [docs/implementation-plan.md](docs/implementation-plan.md).

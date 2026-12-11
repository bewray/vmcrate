# Project conventions

This repository follows the same general rule we want across projects: discover and respect the project's existing conventions before introducing new ones. Keep durable guidance in versioned documentation, keep generated references tied to their source, and make a change understandable from the code, help text, and examples together.

## Working in this repository

- Treat `src/`, its tests, and CLI output as the authority for implemented behavior. `README.md`, `README.ru.md`, `USER_CASES.md`, and `wiki/` explain supported use; plans describe future work. Do not describe a planned capability as shipped.
- `openwiki/` is generated evidence. Retrieve it only when it resolves a relevant architectural question, and refresh it using the documented repository process after source changes. Do not hand-edit generated pages.
- Inspect `git status` before editing. Existing modifications and untracked files belong to the workspace owner unless the task says otherwise. Keep your edits scoped, and do not clean ignored files just because Git does not show them.
- When cleanup is requested, inspect contents and provenance first. Preserve research or diagnostic material by moving it to a clearly named archive outside the repository; check that the destination does not already exist. Record the path and counts without copying sensitive contents into reports.
- Keep platform (macOS/Linux), guest OS (macOS/Linux/Windows), and VM backend (Tart/vetu/other) distinct. Backend capability checks must happen before state or VM mutations. When support differs, say which combination is supported and which constraint applies.
- Keep user-facing command names and backend identifiers canonical. Document aliases next to their canonical identifier and test parsing/round-tripping when behavior changes. Do not infer that similarly named products or terms are aliases without evidence.
- Keep English and Russian documentation in sync when changing user-visible behavior. CLI help, configuration examples, usage docs, and tests should tell the same story.
- Prefer small changes with focused validation. State which checks were run; a mocked backend test is not a real hypervisor run. Do not add broad validation unrelated to the changed behavior.
- Do not commit unless the task explicitly asks for a commit.

## Backend vocabulary and current baseline

The supported adapters are Tart and Vetu; AVF and QEMU remain reserved. `apple` aliases AVF, and the legacy names `microvm`, `micro-vm`, and `microsandbox` resolve to Vetu. A separate Microsandbox-based microVM runtime is under assessment and is not a supported backend. Keep existing `BACKEND=vetu` metadata mapped to Vetu. The word “qwen” has no confirmed mapping and must not be normalized to `qemu` without clarification.

The default is Tart on macOS and Vetu on Linux. Compose services may override that default with `backend: tart` or `backend: vetu`; the selected adapter must pass the host gate. Tart is also admitted on Linux, but has no live Linux verification here. Vetu rejects GUI, host mounts, and Rosetta; vmcrate-managed peer networking requires Tart endpoints. Real Linux/Tart and Linux/Vetu behavior remain unverified. See the support matrix and implementation plan for limits.


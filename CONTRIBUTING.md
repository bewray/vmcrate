# Contributing to vmcrate

Thank you for considering contributing to vmcrate! This is an open-source project managed by the community, and we welcome contributions of all kinds.

## Code of Conduct

This project adheres to the [Rust Community Code of Conduct](https://www.rust-lang.org/conduct). Please read it before participating.

## How Can You Contribute?

### Reporting Bugs

1. **Check the issue list** first — maybe a fix is already in progress
2. **Search existing issues** to avoid duplicates
3. **File a new issue** with:
   - Clear title describing the problem
   - Steps to reproduce
   - Expected vs actual behavior
   - Environment (OS, Tart version, vmcrate version)
   - Relevant logs (especially `~/.vmcrate/logs/audit.log`)

### Developing & Submitting PRs

1. **Fork the repository** and create a branch from `main`
2. **Follow the coding style** — match the existing Rust style (clippy clean, rustfmt)
3. **Write tests** for new functionality — all new code requires tests
4. **Run the full test suite** — `cargo test --locked`, `cargo fmt --all -- --check`, and `cargo clippy --all-targets --locked -- -D warnings` must pass. Do not hardcode test counts; they change as coverage grows.
5. **Update documentation** if API changes — update README, USER_CASES.md, and i18n files
6. **Submit a Pull Request** with a clear description:
   - What problem does this solve?
   - How has the code changed?
   - What tests exist/are new?
   - Any breaking changes?

### Review Process

1. PRs require at least one maintainer approval
2. All CI checks must pass (test suite + clippy)
3. The PR description should include the test results
4. Maintainers may request changes — please address them promptly
5. Once approved, the PR will be merged and you'll be credited in the contributors list

### Reporting Security Issues

**DO NOT** create a public GitHub issue for security vulnerabilities.

Instead, email the maintainers directly at `security@vmcrate.dev` (or the contact listed in the repository). We will handle security issues promptly and discretely.

### Contributor License

By submitting a pull request, you agree that your contributions will be licensed under the [MIT License](LICENSE) (the same as the project).

## Project Structure

| Directory | Purpose |
|-----------|---------|
| `src/` | Source code (Rust) |
| `tests/` | CLI/security integration tests (fake Tart and vetu shims) |
| `scripts/` | Install script and helpers |
| `docs/` | Additional documentation |
| `tests/e2e.rs` | End-to-end tests (requires `VMCRATE_E2E=1`) |
| `USER_CASES.md` | User scenarios with commands and expected results |
| `README.md` / `README.ru.md` | Documentation (Russian/English) |

The CI matrix checks macOS/Tart and Linux/vetu host paths. Real Tart coverage is opt-in and requires a compatible cached image:

```bash
VMCRATE_E2E=1 cargo test --locked --test e2e -- --nocapture
```

The gated E2E test removes its uniquely named VM and isolated state on completion. Do not reuse its generated VM name for manual workloads.

## License

This project is licensed under the [MIT License](LICENSE). By contributing, you agree that your contributions will be licensed under the same terms.

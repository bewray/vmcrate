# Files

- [System Boundaries and Runtime Architecture](system-boundaries.md) - Describes vmcrate’s execution path from clap argument parsing through context construction, command adapters, domain services, the backend-neutral VM API, hypervisor implementations, persistent state, and process exit handling. Use it to locate safe extension points and understand where backend and operational policies belong.
- [VM State, Files, and Lifecycle Invariants](vm-state-and-persistence.md) - Describes the per-VM metadata, mounts, process diagnostics, synchronization copies, provisioning markers, secrets, and OAuth stores rooted at STATE_DIR. Explains how commands reconcile persistent local state with backend-reported VM state and how failures preserve or remove those records.

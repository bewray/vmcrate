> **Archived 2026-12-12.** The OpenVMM runtime is being removed from vmcrate
> (decision dated 2026-12-12; removal staged in
> `docs/plan/micro-runner-backlog.md`, Stage 0); these files are kept as the
> decision evidence archive. Everything below
> is preserved verbatim from the evaluation and describes that window, not
> current vmcrate behavior. Live docs point here via
> `docs/migration/archive-openvmm/`.

# OpenVMM / NVX runtime evaluation

## English

Tart and Vetu remain active. OpenVMM and NVX are planned additive providers; neither adapter is enabled in vmcrate yet. Direct OpenVMM booted ARM64 Linux on the M3 Max at 1 vCPU / 256 MiB, with no disk, NIC, host share or VNC; RPC teardown succeeded. Full UEFI/disk boot and production guest execution are unverified. NVX has a documented Rust SDK for its own Linux-workload microVM model and Linux/Windows runners; macOS availability is not established and no NVX VM was run here.

Read the [plan](migration-plan.md), [profile ADR](../../adr/0002-openvmm-machine-profiles.md), [NVX ADR](../../adr/0003-nvx-provider.md), [minimal boot evidence](minimal-profile-poc.md), [profile assessment](profile-assessment.md), [NVX integration assessment](nvx-integration.md), [threat model](threat-model.md), [progress](progress.md) and [archive/recovery](archive-restore.md). Proposed configuration names are not current CLI options. No production-readiness or comparative performance claim is made.

## Русский

Tart и Vetu сохраняются. OpenVMM и NVX добавлены в план как дополнительные провайдеры; их адаптеры ещё не включены в vmcrate. Прямой OpenVMM загрузил ARM64 Linux на M3 Max с 1 vCPU и 256 МБ RAM, без диска, сети, host shares и VNC; завершение по RPC прошло успешно. Полная VM с UEFI/диском и production guest execution пока не проверены. NVX предоставляет Rust SDK для собственной модели Linux microVM; документированы runners Linux/Windows, macOS не подтверждён, локального запуска NVX не было.

Основные документы: [план](migration-plan.md), [ADR профилей](../../adr/0002-openvmm-machine-profiles.md), [ADR NVX](../../adr/0003-nvx-provider.md), [проверка минимальной VM](minimal-profile-poc.md), [исследование NVX](nvx-integration.md). Названия предлагаемых конфигураций ещё не являются опциями CLI. Удаление Tart отменено; существующие VM, образы, настройки и код сохранены.

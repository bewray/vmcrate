# Managed SSH transport / Управляемый SSH-транспорт

## English

The agent control path invokes OpenSSH with an explicit configuration file setting of `-F none`, the vmcrate-selected identity and per-VM pinned host key store. It disables global known-hosts files, agent forwarding, X11 forwarding, and identity-agent use. This isolates vmcrate's direct-IP control calls from ambient `~/.ssh/config` settings such as `ProxyCommand`, `ProxyJump`, or inherited forwarding rules and uses only the vmcrate per-VM trust store.

The `ssh` and `exec` commands that vmcrate launches directly to a VM IP use this managed transport. A user who runs `ssh <managed-alias>` manually still uses their normal OpenSSH configuration lookup and the generated managed alias; that interactive workflow is not claimed to be isolated from user SSH configuration.

For `exec`, vmcrate sends one remote command string formed by POSIX single-quoting each argument. This is needed because OpenSSH joins multiple local remote-command arguments with spaces. Arguments containing spaces, quotes, dollar signs, backslashes, newlines, Unicode, empty strings, or a leading hyphen retain their shell argument boundaries on a POSIX remote shell. To intentionally run shell syntax, pass it through an explicit command such as `vmcrate exec NAME sh -c '...'`.

Calling `exec` without command arguments retains the existing empty remote-command behavior. It does not start a new shell command through the quoting encoder.

This quoting contract relies on a POSIX-compatible remote shell (as used by the supported Linux and macOS guest profiles) and cannot carry NUL bytes (which command-line arguments cannot represent). Shell quoting protects argument boundaries; it does not make untrusted commands safe to execute. The agent workflow targets Linux guests. Other guest-shell combinations need their own transport contract before they can rely on this guarantee.

This document describes the managed SSH transport contract and its limits; it does not prove host/guest isolation or safe-beta security.

## Русский

Для управляющих SSH-вызовов vmcrate задаёт OpenSSH параметр `-F none`, выбранный vmcrate ключ и хранилище закреплённых host key для конкретной ВМ. Глобальные known-hosts файлы, пересылка SSH-agent, X11 и использование identity-agent отключены. Благодаря этому прямые вызовы vmcrate по IP ВМ не наследуют настройки из пользовательского `~/.ssh/config`, например `ProxyCommand`, `ProxyJump` или правила пересылки, и используют только хранилище доверенных ключей vmcrate для этой ВМ.

Команды `ssh` и `exec`, которые vmcrate запускает напрямую на IP ВМ, используют этот управляемый транспорт. Если пользователь вручную выполняет `ssh <managed-alias>`, OpenSSH использует обычный поиск конфигурации и сгенерированный alias; такая интерактивная команда не считается изолированной от настроек пользовательского SSH.

Команда `exec` передаёт одну удалённую строку: каждый аргумент заключён в POSIX single quotes. Это необходимо, поскольку OpenSSH объединяет несколько локальных аргументов удалённой команды пробелами. На POSIX-совместимой удалённой оболочке сохраняются границы аргументов с пробелами, кавычками, `$`, обратными слешами, переводами строк, Unicode, пустыми значениями и начальным дефисом. Для намеренного запуска shell-синтаксиса передайте его явно, например `vmcrate exec NAME sh -c '...'`.

Вызов `exec` без аргументов команды сохраняет прежнее поведение с пустой удалённой командой. Кодировщик не запускает для этого новую shell-команду.

Этот контракт зависит от POSIX-совместимой удалённой оболочки (как в поддерживаемых профилях Linux и macOS) и не переносит байты NUL (их нельзя представить в аргументе командной строки). Кавычки сохраняют границы аргументов, но не делают выполнение недоверенной команды безопасным. Агентский workflow рассчитан на Linux-гостей. Для других сочетаний гостевой ОС и оболочки нужен отдельный транспортный контракт.

Документ описывает контракт управляемого SSH и его ограничения; он не доказывает изоляцию host/guest или безопасность safe beta.

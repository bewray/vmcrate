# Multi-VM projects

Place `vmcrate-compose.yaml` in the project or pass `-f PATH`.

```yaml
settings:
  prefix: demo-
vm:
  - name: app
    os: macos
    mounts: ["../app:work:sanitize"]
    links: [worker]
  - name: worker
    os: linux
    depends_on: [app]
```

Each service uses its `backend` value or the configured default. The plan accepts a backend per service and validates each selection against the current host; the currently implemented Tart and Vetu adapters target different hosts, so no live mixed-backend project is currently available. On macOS/Tart both guests above run on Tart (the example is host-valid); on a Linux host, vetu is the default and only Linux guests are accepted.

`compose config` prints the **exact** project names (`demo-app`, `demo-worker`); `compose exec` and `compose logs` take the **service** names (`app`, `worker`). Tart supports both guest OS families; Vetu runs Linux guests. Host mounts, GUI and Rosetta are unavailable through vmcrate on Vetu. Managed peer networking requires both endpoints to use Tart's shared guest network; cross-backend links are rejected. `compose up` validates backend and guest capabilities before creating any VM.

```bash
vmcrate compose -f vmcrate-compose.yaml config
vmcrate compose -f vmcrate-compose.yaml pull
vmcrate compose -f vmcrate-compose.yaml up
vmcrate compose -f vmcrate-compose.yaml exec app uname -a
vmcrate compose -f vmcrate-compose.yaml logs app
vmcrate compose -f vmcrate-compose.yaml down
```

`backend` accepts `tart` or `vetu`. `depends_on` controls startup order; profiles and VM selection can narrow the plan. `.env` interpolation supports defaults and required-variable checks. Shell variables take precedence over `.env`. Treat `config` output as public because interpolated values are printed.

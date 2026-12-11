# Building VM images with Sandboxfile

```yaml
from: ghcr.io/cirruslabs/ubuntu:latest
tag: project-base
os: linux
run:
  - scripts/install-tools.sh
  - echo ready > /etc/project-image
```

Build with `vmcrate build -f Sandboxfile.yaml`. Steps run in order over SSH. File steps are relative to the recipe; inline commands run in the guest shell. The result is a stopped local VM that can be cloned. Remove an existing tag before rebuilding it. Compose can build an image on demand with a `build:` field; specifying both `image` and `build` for one VM is invalid.

The builder waits until guest SSH port 22 is available after DHCP before password-based key installation. This matters on first boot of Linux images, where the IP can appear before sshd is ready.

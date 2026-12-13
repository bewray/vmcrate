# Networking between guests

On Tart, Compose `links` maintain a managed `/etc/hosts` block for linked sibling guests, mapping names such as `worker.vmcrate.local` to peer IPs. Compose up refreshes entries; `compose net sync` refreshes after DHCP changes and `compose net status` reports current state. This depends on Tart guests being mutually reachable on its shared network.

For SSH trust, `vmcrate net pair VM_A VM_B` authorizes VM_A to connect to VM_B. The pairing key is created on the host; `--push-key` also copies its private half into VM_A and is an explicit security tradeoff. Use `net unpair` when trust is no longer needed.

Vetu's default network only exposes guests to the host. vmcrate does not configure bridges or guest routing, so managed peer networking and key pairing are unavailable with vetu's default network. Vetu users can configure external networking independently, but vmcrate does not manage those routes. The Tart workflow uses sibling VMs and does not depend on nested virtualization; nested virtualization availability depends on the host and hypervisor.

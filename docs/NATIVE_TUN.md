# Native TUN on macOS

Hide! is evaluating Mihomo's native `utun` backend. The preview stays unprivileged. A controlled test must verify scoped route installation and cleanup before Hide! enables system-wide routes. The scoped [fixture](../Tests/Fixtures/native_tun_lab.yaml) covers one documentation address in each IP family. The unit test invokes Mihomo's configuration checker with `-t` and does not create an interface or change the system's DNS.

## Application routing

Mihomo can match the executable path of a connection's owning process. A TUN interface receives IP packets and has no built-in application selection. Select actual executable paths and account for separate helper processes. Test TCP and UDP individually. A matching name or path is routing metadata and does not establish a code-signing identity.

The strict app rules give each recognized executable its own TCP and UDP policy. When a matching outbound cannot carry the requested transport, an explicit rule rejects it. A final rule rejects unknown or unlisted processes. The standard system routing profile remains separate.

On macOS 27.2.1, the unprivileged loopback check observed `process not found` and verified that the engine rejected the connection. An upstream report notes successful process lookup when the engine runs as root. The privileged native TUN test must establish that result on Hide!'s supported systems before this feature appears as available. An application proxy profile can route compatible applications explicitly while the system test remains pending.

[Mihomo TUN settings](https://wiki.metacubex.one/en/config/inbound/tun/) · [Process routing rules](https://wiki.metacubex.one/en/config/rules/) · [Upstream macOS process lookup investigation](https://github.com/MetaCubeX/mihomo/issues/3355)

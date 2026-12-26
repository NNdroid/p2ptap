# p2ptap

p2ptap is a peer-to-peer Layer 2 TAP VPN built on [go-libp2p](https://github.com/libp2p/go-libp2p). It connects nodes as a distributed virtual Ethernet switch, providing LAN-style IPv4/IPv6 connectivity, broadcast, and multicast without requiring a centralized data-plane server.

## Features

- **Layer 2 virtual switching** — Forwards complete Ethernet frames, learns MAC addresses, and floods broadcast and multicast traffic such as ARP, mDNS, and NDP.
- **Multiple transports** — Supports QUIC, WebRTC Direct, WebTransport, and TCP, with optional TCP Brutal congestion control.
- **Direct-path preference** — Races direct and relayed connections, gives direct connections a preference window, and automatically returns traffic to a direct path when it becomes available.
- **Flexible routing strategies** — `best_path` chooses among existing streams using topology priority and local write performance; `redundant` duplicates over existing streams; `fallback` tries existing streams in order. Strategies do not establish additional transports or guarantee the lowest RTT.
- **End-to-end TAP diagnostics** — The Web UI can test real bidirectional ICMP traffic across both TAP interfaces and distinguish stale metadata, peer firewall failures, and unreachable paths.
- **Traffic obfuscation** — Provides `fixed`, `block`, `random`, `dynamic`, and `auto` padding modes.
- **Security** — Uses Ed25519 node identities, Noise/TLS 1.3 encryption, PSK-based private-network isolation, and MAC anti-spoofing checks.
- **Exit nodes** — Allows selected peers to provide Internet access through NAT forwarding.
- **Built-in Web UI** — Includes live throughput, protocol statistics, and network diagnostics.
- **OpenWrt integration** — Includes a LuCI application for native configuration management.
- **Cross-platform builds** — Supports Linux, Windows, macOS, and multiple CPU architectures as a single binary.

## Quick Start

Download a prebuilt binary from [GitHub Releases](https://github.com/NNdroid/p2ptap/releases), or build from source with Go 1.26 or later:

```bash
go build -o p2ptap ./cmd/p2ptap

# Generate a default configuration.
./p2ptap genconf -o config.json

# Run p2ptap on Linux.
sudo ./p2ptap run -c config.json
```

On Windows, run the terminal as Administrator and omit `sudo`.

The Web UI listens on the configured TAP address. For example, a node with `tap_ip` set to `10.0.0.1/24` is normally available at `http://10.0.0.1`.

The dashboard has four pages: **Overview** for addresses and live traffic, **Peers** for connections and topology, **Routing & firewall** for gateways, routes and ACL status, and **Diagnostics** for probes and logs. Discovery metadata, forwarding tables, system/encryption details, protocol streams and capture tools expand on demand. ACL rules use the settings editor; opening it does not add a rule, and Cancel discards edits. The connection indicator marks retained data as stale when refresh fails. Logs and capture streams connect while the diagnostics page is visible.

Browser regression checks use local API fixtures: install the development dependencies `playwright` and `ws`, make them available on `NODE_PATH`, then run `node scripts/test-webui.cjs`. The check uses installed Chrome by default; set `WEBUI_BROWSER_EXE` to another Chromium executable if needed. These checks cover desktop/mobile navigation and configuration interactions without requiring a live VPN.

## Build Versions and Releases

Build scripts generate `v1.0.YYYYMMDD.COUNT-HASH7`, for example
`v1.0.20261003.60-abc1234`. The date is the source commit's UTC date, `COUNT`
is the number of commits reachable from the source commit (`git rev-list --count`),
and `HASH7` is exactly the first seven characters of its full Git hash. Automatic
versioning requires full Git history; use `git fetch --unshallow` for a shallow checkout.

In Actions → **Build & Release** → **Run workflow**:

- Leave **version** empty to generate the version, or enter an override such as
  `v1.2.3` or `v1.0.20261003.60-abc1234` (the `v` prefix is optional).
- **publish_release** defaults to checked. Uncheck it to build and upload Actions
  artifacts without creating/updating a GitHub Release or publishing the OpenWrt
  feed. All build targets use the same resolved version.

Local builds accept the same override through `P2PTAP_VERSION`. OpenWrt builds
use `P2PTAP_PKG_VERSION`; the daemon retains the complete version, while APK/LuCI
package metadata uses the numeric portion and the Git commit count as `PKG_RELEASE`.
An existing release tag pointing to another commit is rejected before a publishing
build starts.

## Two-Node Setup

Each node needs its own configuration and identity key. For two nodes to share the same virtual Ethernet segment:

- Use the same `psk` on both nodes.
- Assign a unique `tap_ip`, `tap_ipv6`, and `tap_mac` to each node.
- Give each node a different `node_key_file`; do not copy the same generated node key to both systems.
- Enable mDNS when both nodes can discover each other on the local network, or add reachable p2ptap addresses under `static_peers`.
- Static and bootstrap entries must be complete multiaddrs ending in `/p2p/<PeerID>`, for example `/ip4/192.0.2.1/tcp/4001/p2p/<PeerID>` or `/ip6/2001:db8::1/udp/4001/quic-v1/p2p/<PeerID>`. Bare IPs and peer IDs are rejected. Static peers can also use relay fallback. An explicitly empty bootstrap list is supported for static-only meshes.
- WebUI saves report pending restart fields against the active startup configuration. Changes to `static_peers` or `transport_strategy` require a restart; the stats continue to report the strategy actually used by the dispatcher. Android saves use the app configuration store, so restarting the VPN loads the saved values.
- The WebUI overview emphasizes measured upload/download rates. The peer list shows five essential columns and opens full live details, separating local link traffic from peer-reported node totals. Topology, logs and capture tools expand on demand; log and capture streams connect only while their panels are open. Ping, route tracing and connectivity checks share one target input.
- Padding settings may differ between nodes: the wire framing is self-describing, so each side pads (or coalesces, or fragments) per its own rule while the other decodes unchanged — different `enable` flags, padding rules, coalescing knobs, fragment caps and MTUs are all covered by the padding interop tests. The payload encryption algorithm is negotiated per peer at handshake.

Example TAP addresses:

| Node | IPv4 | IPv6 | MAC address |
| --- | --- | --- | --- |
| A | `10.0.0.1/24` | `fd00::1/64` | `02:d9:99:28:0e:80` |
| B | `10.0.0.2/24` | `fd00::2/64` | `02:f1:37:4f:8e:8e` |

The public IPFS bootstrap peers can help with DHT discovery, but they are not p2ptap circuit-relay servers. If the nodes cannot establish a direct connection, configure a compatible p2ptap relay or provide reachable static peer addresses.

## Linux TAP Requirements

p2ptap creates and owns its TAP interface through `/dev/net/tun`, then configures its MTU, MAC address, IPv4 address, and IPv6 address. Run it as `root` or grant the binary the capabilities required to create and configure network interfaces.

The configured `tap_name` must not already exist when p2ptap starts. This prevents the process from attaching to an existing TAP queue that it does not own.

At startup, p2ptap reads the interface MAC address back from the Linux kernel and verifies it against `tap_mac`. A mismatch is treated as a fatal startup error because received Ethernet frames are rewritten to the actual local TAP destination MAC. Continuing with a stale MAC would make frame injection appear successful while the kernel silently discards the frame.

## TAP Data-Path Diagnostics

Set `log_level` to `debug` to trace a frame through the complete data path:

```text
local OS
  -> TAP ingress
  -> Tx Pack
  -> libp2p transport
  -> Rx raw frame
  -> TAP inject
  -> remote OS
```

The most useful debug messages are:

- `TAP ingress` — p2ptap read an Ethernet frame generated by the local kernel from the TAP device.
- `TAP ARP request` or `TAP NDP solicitation` — the ingress frame was decoded as address-resolution traffic.
- `Tx Pack` — the frame was packed and selected for transmission to a peer.
- `Rx raw frame` — a complete overlay frame was received from a peer stream.
- `TAP inject` — the complete Ethernet frame was written to the local TAP device.

If `tcpdump` sees an outgoing ARP request on `p2ptap0` but the process never logs `TAP ingress`, the TAP file descriptor is not receiving the kernel frame. If `TAP ingress` is present but `Tx Pack` is absent, inspect peer selection and routing. If the remote node logs `Rx raw frame` but not `TAP inject`, inspect frame validation, unpacking, and the reported injection error. The startup `TAP MAC verified` message confirms that the configured MAC and the kernel interface MAC agree.

## Building Linux Binaries

Cross-compile static Linux binaries with:

```bash
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o p2ptap-linux-amd64 ./cmd/p2ptap
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o p2ptap-linux-arm64 ./cmd/p2ptap
```

Copy the binary and a node-specific configuration to each Linux system. Generate or retain a separate `node.key` on every node.

## Testing

Run the complete test suite before distributing a binary:

```bash
go test ./... -timeout 3m
```

## Documentation

- [Configuration reference](docs/config-reference.md)
- [Architecture](docs/architecture.md)
- [TAP data flow](docs/tap-dataflow.md)
- [Platform-specific TAP implementation](docs/tap-platform.md)
- [P2P transport](docs/p2p-transport.md)
- [Network and forwarding behavior](docs/network-and-forwarding.md)
- [Exit nodes and protection](docs/exit-node-and-protect.md)
- [Web UI and API](docs/web-and-api.md)

## License

p2ptap is licensed under the MIT License. See [LICENSE](LICENSE) for details.

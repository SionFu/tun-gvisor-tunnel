# TUN gVisor Tunnel

Small Go example that reads packets from a Linux TUN device, parses IPv4/TCP/UDP/DNS, and forwards only whitelisted-domain traffic over a transparent custom TCP framing protocol.

The TCP handshake is intentionally `TUN1`, not RDP. It does not impersonate RDP or any other real protocol.

Note: direct imports of `gvisor.dev/gvisor/pkg/tcpip/header` currently pull in gVisor generated/internal packages that do not compile cleanly with ordinary `go build` in this environment. The packet parser is therefore implemented locally as a minimal IPv4/TCP/UDP/DNS parser while preserving the same tunnel architecture.

## Build

```bash
go build ./...
```

## Example

Server:

```bash
sudo ip tuntap add dev tun0 mode tun
sudo ip addr add 10.10.0.1/24 dev tun0
sudo ip link set tun0 up
sudo ./tun-gvisor-tunnel -mode server -tun tun0 -listen :3389
```

Client:

```bash
sudo ip tuntap add dev tun0 mode tun
sudo ip addr add 10.10.0.2/24 dev tun0
sudo ip link set tun0 up
sudo ./tun-gvisor-tunnel -mode client -tun tun0 -server SERVER_IP:3389 -allow example.com
```

Route and DNS setup are environment-specific. The client filters by observing DNS packets for `-allow` domains and learning A records for those names for 10 minutes.

# Tailscale DERP Relay Transport

`DNDerpTransportProvider` is a first-class, standalone DeviceNet relay transport built on the official **Tailscale DERP v2** protocol (`tailscale.com/cmd/derper`). It operates independently from libp2p Circuit Relay v2 and works cleanly over a single HTTP or HTTPS entrypoint (`location /derp`) behind Nginx, Higress, or another HTTP/1.1 reverse proxy—even in private or on-premises IP-only deployments without domain names or public TLS certificates.

## Architecture & Security Model

- **First-class transport identity**: Reports `path.kind === 'relay'`, `path.mechanism === 'derp'`, `path.route === 'derp'`, and `path.relayUrl === <originalConfiguredUrl>`.
- **Official DERP v2 wire protocol**: Connects via standard `HTTP/1.1 101 Switching Protocols` (`Upgrade: DERP`), performs the NaCl `box` (Curve25519 + HSalsa20 + XSalsa20-Poly1305) `FrameServerKey` / `FrameClientInfo` / `FrameServerInfo` handshake, and handles `FrameSendPacket`, `FrameRecvPacket`, `FrameKeepAlive`, `FrameNotePreferred`, `FramePeerGone`, `FramePeerPresent`, `FramePing`/`FramePong`, `FrameHealth`, and `FrameRestarting`.
- **Untrusted relay, end-to-end encrypted**: Each device deterministically derives a Curve25519 DERP routing key from its DeviceNet Ed25519 identity. Peer-to-peer sessions perform an ephemeral X25519 + Ed25519 mutually authenticated handshake bound to both DERP routing keys and connection bindings (`group`, `usage`), then encrypt all multiplexed stream traffic with ChaCha20-Poly1305 AEAD. The DERP server never sees plaintext and cannot spoof peers or tamper with frames.
- **Reliable multiplexed streams**: Because `derper` enforces a 64 KiB `MaxPacketSize` and a bounded per-client send queue (32 packets), `DNDerpTransportProvider` segments stream writes into 16 KiB chunks with selective-ACK (SACK) retransmission, pacing, and per-stream credit-based flow control.
- **Make-Before-Break friendly**: Pairs naturally with `DNConnectionManager`'s `transportOrder` (for example `['lan-tcp', 'webrtc', 'derp']`) and `runtime.upgradeConnection(peerId)` so connections start immediately over DERP and transparently upgrade to direct LAN TCP or WebRTC without interrupting in-flight channels.

## SDK Usage

```ts
import { createDeviceNetwork, DNDerpTransportProvider } from 'devicenet'
import { DNTcpTransportProvider } from 'devicenet/builtins'

const derp = new DNDerpTransportProvider({
  name: 'derp',
  type: 'derp',
  derpUrls: [
    'http://10.0.10.20/derp',         // Plaintext IP-only on-prem proxy (no domain required)
    'https://10.0.10.21:443/derp',    // Optional secondary failover relay
  ],
  // Set rejectUnauthorized: false only when using self-signed internal TLS certificates:
  // rejectUnauthorized: false,
})

const network = createDeviceNetwork({
  identityStore,
  groups: {
    default: {
      transportOrder: ['lan-tcp', 'webrtc', 'derp'],
    },
  },
})

network.registerTransport(tcp)
network.registerTransport(derp)
await network.start()
await derp.waitReady()

// Update relay URLs dynamically at runtime without recreating the runtime:
await derp.setDerpUrls(['http://10.0.10.25/derp'])
```

### URL Normalization

`DNDerpTransportProvider` accepts `http://`, `https://`, `ws://`, and `wss://` URLs:

- `ws://` and `wss://` are normalized to HTTP(S) Upgrade requests automatically.
- A bare origin such as `http://10.0.10.20:3340` defaults its path to `/derp`.
- Trailing slashes (such as `http://10.0.10.20/derp/`) are normalized to `/derp` on the wire to avoid unnecessary reverse-proxy redirects, while preserving the exact configured string in `connection.path.relayUrl`.

## Self-Hosted `derper` Deployment (Docker Compose)

### 1. Standard Mode (DERP Relay + Built-In STUN on `3478/udp`)

```yaml
services:
  derper:
    image: ghcr.io/tailscale/derper:latest
    # Or build from official source: go install tailscale.com/cmd/derper@latest
    container_name: devicenet-derper
    restart: unless-stopped
    command:
      - /app/derper
      - -a=:3340
      - -http-port=-1
      - -stun=true
      - -stun-port=3478
      - -verify-clients=false
      - -c=/var/lib/derper/derper.key
    ports:
      - "127.0.0.1:3340:3340/tcp" # Proxied via Nginx/Higress on 80/443
      - "3478:3478/udp"           # Built-in STUN server
    volumes:
      - derper_data:/var/lib/derper

volumes:
  derper_data:
```

### 2. Zero-UDP / TCP-Only Mode (`-stun=false`)

When firewalls block all UDP traffic or an external STUN server is already deployed:

```yaml
    command:
      - /app/derper
      - -a=:3340
      - -http-port=-1
      - -stun=false
      - -verify-clients=false
      - -c=/var/lib/derper/derper.key
```

### 3. Client Admission Control (`-verify-client-url`)

To restrict relay access to authorized devices in multi-tenant or internet-facing deployments without running `tailscaled`, point `-verify-client-url` at an internal HTTP admission webhook that validates each connecting device's DERP Curve25519 node public key:

```yaml
    command:
      - /app/derper
      - -a=:3340
      - -http-port=-1
      - -stun=true
      - -stun-port=3478
      - -verify-clients=false
      - -verify-client-url=http://admission-service:8080/derp/verify
      - -verify-client-url-fail-open=false
      - -c=/var/lib/derper/derper.key
```

> **Built-in STUN compatibility (`derpStunCompat`)**: Tailscale `derper`'s STUN listener implements RFC 5389 amplification protection and expects `SOFTWARE` (`0x8022`) and CRC32 `FINGERPRINT` (`0x8028`) attributes in STUN Binding Requests, and its dual-stack listener can return IPv4-mapped IPv6 addresses (`::ffff:x.x.x.x`) in `XOR-MAPPED-ADDRESS`. By default (`derpStunCompat: true`), `DNWebRTCTransportProvider` automatically appends `SOFTWARE = "tailnode"` and a valid `FINGERPRINT` to outbound unauthenticated STUN Binding Requests and unmaps IPv4-mapped IPv6 reflexive addresses to standard IPv4, while leaving authenticated ICE connectivity checks (`MESSAGE-INTEGRITY`), TURN requests, and standard RFC 5389 STUN servers (`coturn`, Google STUN, etc.) untouched and 100% compatible. This allows a single `derper` container to serve both `/derp` relay traffic and built-in STUN NAT traversal out of the box:
>
> ```ts
> import { DNWebRTCTransportProvider } from 'devicenet/builtins'
>
> const webrtc = new DNWebRTCTransportProvider({
>   name: 'webrtc',
>   type: 'webrtc',
>   signaling,
>   iceServers: [{ urls: 'stun:10.0.10.20:3478' }],
>   // Enabled by default; set to false only if you need raw bare STUN Binding Requests:
>   derpStunCompat: true,
> })
> ```
>
> If you instantiate `werift`'s `RTCPeerConnection` directly outside `DNWebRTCTransportProvider`, call `installDerpStunCompat()` from `devicenet/builtins` once at startup.

## Reverse Proxy Configuration (IP-Only, Zero Domain Required)

### Nginx (`location /derp` on Plaintext Port 80 or TLS Port 443)

Expose `derper` alongside existing HTTP services on your single `80/443` entrypoint without requiring a DNS domain name:

```nginx
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      close;
}

server {
    listen 80;
    # For HTTPS on-prem with a certificate (including IP SAN certs):
    # listen 443 ssl;
    # ssl_certificate     /etc/nginx/certs/server.crt;
    # ssl_certificate_key /etc/nginx/certs/server.key;
    server_name _;

    location /derp {
        proxy_pass http://127.0.0.1:3340;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;

        # Long-lived binary tunnel settings (critical for DERP):
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
        proxy_buffering off;
        proxy_request_buffering off;
    }
}
```

### Higress / Envoy Notes

When routing `/derp` through Higress or Envoy:

1. Allow `DERP` in `upgrade_configs` (in addition to `websocket`) so Envoy forwards `HTTP/1.1 101 Switching Protocols` with `Upgrade: DERP`.
2. Disable route timeouts (`timeout: 0s`) and response buffering on the `/derp` route so persistent DERP tunnels stay open cleanly.

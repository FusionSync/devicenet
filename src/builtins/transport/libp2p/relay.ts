import { createLogger, errorCode } from '../../../internal/logger.js'
const log = createLogger('transport:relay')
import type * as C from '../../../contracts/index.js'
import { DNError } from '../../../errors.js'
import type { Multiaddr } from '@multiformats/multiaddr'
import { multiaddr } from '@multiformats/multiaddr'
import { circuitRelayTransport } from '@libp2p/circuit-relay-v2'
import { tcp } from '@libp2p/tcp'
import { DNTcpTransportProvider } from './tcp.js'

export interface DNRelayProviderOptions<T = unknown> {
  readonly name: string
  readonly type: C.TransportType
  readonly capabilities: C.DNTransportCapabilities
  readonly config: T
  readonly relayAddresses?: readonly string[]
}

export class DNRelayTransportProvider<T = unknown> implements C.DNTransportProvider {
  readonly name: string
  readonly type: C.TransportType
  readonly capabilities: C.DNTransportCapabilities
  private readonly delegate: DNTcpTransportProvider
  private allowed: Multiaddr[]

  constructor(options: DNRelayProviderOptions<T>) {
    this.name = options.name
    this.type = options.type
    this.capabilities = options.capabilities
    this.allowed = parseRelays(options.relayAddresses ?? [])

    const isAllowed = (address: unknown): boolean => {
      if (this.allowed.length === 0 || typeof address !== 'string') return false
      const marker = address.indexOf('/p2p-circuit/p2p/')
      if (marker < 0) return false
      try {
        const relay = multiaddr(address.slice(0, marker))
        return this.allowed.some((candidate) => candidate.equals(relay))
      } catch { return false }
    }

    this.delegate = new DNTcpTransportProvider({
      name: options.name,
      type: options.type,
      advertiseHosts: [],
      capabilities: options.capabilities,
      maxPending: 32,
      dialTimeoutMs: 10_000,
      closeTimeoutMs: 5_000,
      allowDial: () => true,
      transportFactories: [tcp(), circuitRelayTransport()],
      listenAddresses: this.allowed.map((address) => address.encapsulate('/p2p-circuit')),
      publishMultiaddrEndpoints: true,
      multiaddrEndpointType: options.type,
      faultTolerantListen: true,
      allowEndpoint: isAllowed,
      filterPublishedMultiaddr: (address) => isAllowed(address.toString()),
      endpointToMultiaddr: (address) => {
        if (!isAllowed(address)) throw new DNError('ENDPOINT_INVALID', 'Relay endpoint is not allowed')
        return multiaddr(String(address))
      },
      connectionPath: {
        kind: 'relay',
        mechanism: 'circuit-relay',
        route: 'circuit_relay',
      },
      resolveConnectionPath: (connection) => {
        const remoteAddr = connection.remoteAddr?.toString() ?? ''
        const marker = remoteAddr.indexOf('/p2p-circuit')
        const relayUrl = marker > 0
          ? remoteAddr.slice(0, marker)
          : this.allowed[0]?.toString()
        return {
          kind: 'relay',
          mechanism: 'circuit-relay',
          route: 'circuit_relay',
          ...(relayUrl ? { relayUrl } : {}),
        }
      },
    })
  }

  /**
   * Hot-update allowed Circuit Relay multiaddrs (supports empty initial list, additions, and removals).
   * Updates libp2p circuit-relay reservations and publishes latest `/p2p-circuit` local endpoints.
   */
  async setAllowedRelays(relays: readonly string[]): Promise<void> {
    const next = parseRelays(relays)
    const unchanged = next.length === this.allowed.length
      && next.every((addr, index) => addr.equals(this.allowed[index]!))
    if (unchanged) return
    this.allowed = next
    await this.delegate.updateListenAddresses(
      next.map((address) => address.encapsulate('/p2p-circuit')),
    )
  }

  get dialTimeoutMs(): number {
    return this.delegate.dialTimeoutMs
  }

  canDial(endpoint: C.DNDeviceEndpoint): boolean { return endpoint.transport === this.type && this.delegate.canDial(endpoint) }
  start(context: C.DNTransportContext): Promise<void> { log.info('provider.start'); return this.delegate.start(context) }
  dial(endpoint: C.DNDeviceEndpoint, context: C.DNTransportDialContext): Promise<C.DNTransportConnection> { log.info('dial.start peer=%s', context.expectedPeer); return this.delegate.dial(endpoint, context) }
  stop(): Promise<void> { log.info('provider.stop'); return this.delegate.stop() }
}

function parseRelays(relays: readonly string[]): Multiaddr[] {
  const seen = new Set<string>()
  const parsed: Multiaddr[] = []
  for (const raw of relays) {
    const trimmed = raw.trim()
    if (!trimmed) continue
    try {
      const ma = multiaddr(trimmed)
      const normalized = ma.toString()
      if (seen.has(normalized)) continue
      seen.add(normalized)
      parsed.push(ma)
    } catch {
      log.error('relay.invalid_multiaddr value=%j', raw)
    }
  }
  return parsed
}

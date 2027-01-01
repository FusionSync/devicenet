import { randomBytes } from 'node:crypto'
import type * as C from '../../../contracts/index.js'
import { DNError } from '../../../errors.js'
import { createLogger, errorCode } from '../../../internal/logger.js'
import {
  DERP_KEY_BYTES,
  E2E_SESSION_ID_BYTES,
  type DerpKeyPair,
  deriveDerpNodeKeyPair,
  fromHex,
  toHex,
} from './crypto.js'
import { DNDerpClient, normalizeDerpUrl } from './client.js'
import type { DerpPeerGoneReasonCode } from './protocol.js'
import {
  DNDerpConnection,
  OuterPacketKind,
  detectIncompatibleOuterPacket,
  encodeOuterPacketWithMagic,
  parseOuterPacket,
} from './session.js'

const log = createLogger('transport:derp')

export const DEFAULT_DERP_TRANSPORT_NAME = 'derp'
export const DEFAULT_DERP_TRANSPORT_TYPE = 'derp'

export interface DNDerpEndpointAddress {
  readonly url: string
  readonly nodeKey: string
}

export interface DNDerpTransportProviderOptions {
  readonly name?: string
  readonly type?: C.TransportType
  readonly derpUrls?: readonly string[]
  readonly capabilities?: C.DNTransportCapabilities
  readonly headers?: Readonly<Record<string, string>>
  readonly rejectUnauthorized?: boolean
  readonly connectTimeoutMs?: number
  readonly dialTimeoutMs?: number
  readonly pingIntervalMs?: number
  readonly pingTimeoutMs?: number
  readonly heartbeatIntervalMs?: number
  readonly heartbeatTimeoutMs?: number
  readonly reconnectInitialDelayMs?: number
  readonly reconnectMaxDelayMs?: number
  readonly maxPendingInbound?: number
}

export interface DNDerpConfigUpdate {
  readonly derpUrls?: readonly string[]
  readonly headers?: Readonly<Record<string, string>>
  readonly rejectUnauthorized?: boolean
  readonly connectTimeoutMs?: number
  readonly dialTimeoutMs?: number
}

export function formatDerpEndpointUrl(baseUrl: string, nodeKeyHex: string): string {
  const normalized = normalizeDerpUrl(baseUrl)
  const sep = normalized.originalUrl.includes('?') ? '&' : '?'
  return `derp://${normalized.originalUrl}${sep}key=${nodeKeyHex.toLowerCase()}`
}

export function parseDerpEndpointAddress(value: unknown): DNDerpEndpointAddress | undefined {
  if (typeof value === 'string') {
    const trimmed = value.trim()
    if (!trimmed) return undefined
    const withoutPrefix = trimmed.startsWith('derp://') ? trimmed.slice('derp://'.length) : trimmed
    try {
      const parsed = new URL(withoutPrefix)
      const key = parsed.searchParams.get('key')?.trim().toLowerCase()
      if (!key || !/^[0-9a-f]{64}$/.test(key)) return undefined
      parsed.searchParams.delete('key')
      const baseUrl = parsed.toString()
      normalizeDerpUrl(baseUrl)
      return { url: baseUrl, nodeKey: key }
    } catch {
      return undefined
    }
  }
  if (!value || typeof value !== 'object' || Array.isArray(value)) return undefined
  const record = value as Record<string, unknown>
  if (typeof record.url !== 'string' || typeof record.nodeKey !== 'string') return undefined
  const nodeKey = record.nodeKey.trim().toLowerCase()
  if (!/^[0-9a-f]{64}$/.test(nodeKey)) return undefined
  try {
    const normalized = normalizeDerpUrl(record.url)
    return { url: normalized.originalUrl, nodeKey }
  } catch {
    return undefined
  }
}

export class DNDerpTransportProvider implements C.DNTransportProvider {
  readonly name: string
  readonly type: C.TransportType
  readonly capabilities: C.DNTransportCapabilities

  private derpUrls: string[]
  private headers: Readonly<Record<string, string>>
  private rejectUnauthorized: boolean
  private connectTimeoutMs: number
  private _dialTimeoutMs: number
  private readonly pingIntervalMs: number
  private readonly pingTimeoutMs: number
  private readonly heartbeatIntervalMs: number
  private readonly heartbeatTimeoutMs: number
  private readonly reconnectInitialDelayMs: number
  private readonly reconnectMaxDelayMs: number
  private readonly maxPendingInbound: number

  private context: C.DNTransportContext | undefined
  private keyPair: DerpKeyPair | undefined
  private localDerpKeyHex: string | undefined
  private endpointDispose: C.Dispose | undefined
  private readonly clients = new Map<string, DNDerpClient>() // keyed by canonicalUrl
  private clientOrder: string[] = [] // ordered canonicalUrls
  private readonly sessions = new Map<string, { connection: DNDerpConnection; canonicalUrl: string }>()
  private readonly pendingInboundTimers = new Map<string, ReturnType<typeof setTimeout>>()

  constructor(options: DNDerpTransportProviderOptions = {}) {
    this.name = options.name ?? DEFAULT_DERP_TRANSPORT_NAME
    this.type = options.type ?? DEFAULT_DERP_TRANSPORT_TYPE
    this.capabilities = options.capabilities ?? { multiplex: true, dedicated: true }
    this.derpUrls = deduplicateDerpUrls(options.derpUrls ?? [])
    this.headers = options.headers ? { ...options.headers } : {}
    this.rejectUnauthorized = options.rejectUnauthorized ?? true
    this.connectTimeoutMs = options.connectTimeoutMs ?? 10_000
    this._dialTimeoutMs = options.dialTimeoutMs ?? 15_000
    this.pingIntervalMs = options.pingIntervalMs ?? 25_000
    this.pingTimeoutMs = options.pingTimeoutMs ?? 10_000
    this.heartbeatIntervalMs = options.heartbeatIntervalMs ?? 20_000
    this.heartbeatTimeoutMs = options.heartbeatTimeoutMs ?? 10_000
    this.reconnectInitialDelayMs = options.reconnectInitialDelayMs ?? 300
    this.reconnectMaxDelayMs = options.reconnectMaxDelayMs ?? 15_000
    this.maxPendingInbound = options.maxPendingInbound ?? 32
  }

  get dialTimeoutMs(): number {
    return this._dialTimeoutMs
  }

  getDerpUrls(): readonly string[] {
    return [...this.derpUrls]
  }

  getLocalNodeKey(): string | undefined {
    return this.localDerpKeyHex
  }

  getLocalAddresses(): readonly DNDerpEndpointAddress[] {
    if (!this.localDerpKeyHex) return []
    const nodeKey = this.localDerpKeyHex
    return this.clientOrder
      .map((canonical) => this.clients.get(canonical))
      .filter((client): client is DNDerpClient => client !== undefined)
      .map((client) => ({ url: client.urlInfo.originalUrl, nodeKey }))
  }

  /**
   * Returns true if at least one configured DERP relay client is connected and ready.
   */
  isConnected(): boolean {
    for (const client of this.clients.values()) {
      if (client.isConnected) return true
    }
    return false
  }

  /**
   * Waits until at least one configured DERP relay completes HTTP Upgrade and DERP v2 handshake.
   */
  async waitReady(timeoutMs = this.connectTimeoutMs, signal?: AbortSignal): Promise<void> {
    if (this.clients.size === 0) {
      throw new DNError('PROVIDER_UNAVAILABLE', 'No DERP relay URLs are configured')
    }
    const ordered = this.clientOrder
      .map((canonical) => this.clients.get(canonical))
      .filter((client): client is DNDerpClient => client !== undefined)
    if (ordered.some((client) => client.isConnected)) return
    await Promise.any(ordered.map((client) => client.waitConnected(timeoutMs, signal))).catch((error) => {
      if (error instanceof AggregateError && error.errors.length > 0) {
        const first = error.errors[0]
        throw first instanceof Error ? first : new DNError('CONNECTION_FAILED', String(first))
      }
      throw error
    })
  }

  /**
   * Dynamically replaces the configured DERP relay URLs (supports empty list, additions,
   * removals, and priority reordering) without tearing down unaffected relay connections.
   */
  async setDerpUrls(urls: readonly string[]): Promise<void> {
    const next = deduplicateDerpUrls(urls)
    const unchanged = next.length === this.derpUrls.length
      && next.every((url, index) => url === this.derpUrls[index])
    if (unchanged) return
    this.derpUrls = next
    if (this.context && this.keyPair) {
      await this.syncClients()
      await this.publishLocalEndpoints()
    }
  }

  /**
   * Alias for setDerpUrls() for uniform dynamic relay configuration across relay transports.
   */
  async setAllowedRelays(urls: readonly string[]): Promise<void> {
    await this.setDerpUrls(urls)
  }

  /**
   * Dynamically updates DERP URLs and/or HTTP/TLS client options.
   */
  async updateConfig(patch: DNDerpConfigUpdate): Promise<void> {
    let rebuildAll = false
    if (patch.headers !== undefined) {
      this.headers = { ...patch.headers }
      rebuildAll = true
    }
    if (patch.rejectUnauthorized !== undefined && patch.rejectUnauthorized !== this.rejectUnauthorized) {
      this.rejectUnauthorized = patch.rejectUnauthorized
      rebuildAll = true
    }
    if (patch.connectTimeoutMs !== undefined) {
      this.connectTimeoutMs = patch.connectTimeoutMs
    }
    if (patch.dialTimeoutMs !== undefined) {
      this._dialTimeoutMs = patch.dialTimeoutMs
    }
    if (patch.derpUrls !== undefined) {
      this.derpUrls = deduplicateDerpUrls(patch.derpUrls)
    }
    if (this.context && this.keyPair) {
      if (rebuildAll) {
        await this.stopAllClients()
      }
      await this.syncClients()
      await this.publishLocalEndpoints()
    }
  }

  canDial(endpoint: C.DNDeviceEndpoint): boolean {
    if (endpoint.transport !== this.type) return false
    if (this.derpUrls.length === 0) return false
    const parsed = parseDerpEndpointAddress(endpoint.address)
    if (!parsed) return false
    try {
      const canonical = normalizeDerpUrl(parsed.url).canonicalUrl
      if (this.clients.size > 0) {
        return this.clients.has(canonical)
      }
      return this.derpUrls.some((url) => normalizeDerpUrl(url).canonicalUrl === canonical)
    } catch {
      return false
    }
  }

  async start(context: C.DNTransportContext): Promise<void> {
    log.info('provider.start name=%j urls=%d', this.name, this.derpUrls.length)
    if (this.context) return
    this.context = context
    this.keyPair = await deriveDerpNodeKeyPair(context.localKey)
    this.localDerpKeyHex = toHex(this.keyPair.publicKey)
    await this.syncClients()
    await this.publishLocalEndpoints()
  }

  async stop(): Promise<void> {
    log.info('provider.stop name=%j', this.name)
    await this.endpointDispose?.()
    this.endpointDispose = undefined
    this.context = undefined

    for (const timer of this.pendingInboundTimers.values()) {
      clearTimeout(timer)
    }
    this.pendingInboundTimers.clear()

    const active = [...this.sessions.values()].map((entry) => entry.connection)
    this.sessions.clear()
    await Promise.allSettled(active.map((conn) => conn.close()))

    await this.stopAllClients()
    this.keyPair = undefined
    this.localDerpKeyHex = undefined
  }

  async dial(endpoint: C.DNDeviceEndpoint, context: C.DNTransportDialContext): Promise<C.DNTransportConnection> {
    const startedAt = Date.now()
    const totalTimeoutMs = Math.max(100, Math.min(context.timeoutMs ?? this._dialTimeoutMs, this._dialTimeoutMs))
    log.info('dial.start name=%j peer=%s timeoutMs=%d', this.name, context.expectedPeer, totalTimeoutMs)
    if (!this.context || !this.keyPair || !this.localDerpKeyHex) {
      throw new DNError('PROVIDER_UNAVAILABLE', 'DERP transport provider is not started')
    }
    if (!this.canDial(endpoint)) {
      throw new DNError('ENDPOINT_INVALID', 'DERP endpoint is invalid or not in configured relay list')
    }
    const parsed = parseDerpEndpointAddress(endpoint.address)!
    const canonical = normalizeDerpUrl(parsed.url).canonicalUrl
    const client = this.clients.get(canonical)
    if (!client) {
      throw new DNError('TRANSPORT_UNAVAILABLE', `No DERP client configured for ${parsed.url}`)
    }
    if (parsed.nodeKey === this.localDerpKeyHex) {
      throw new DNError('ENDPOINT_INVALID', 'Cannot dial local DERP node key')
    }

    const deadline = startedAt + totalTimeoutMs

    // Wait for this DERP relay client to be connected before sending handshake.
    // Nudge immediately if the client is sleeping on a reconnect backoff timer.
    if (!client.isConnected) {
      client.triggerReconnectNow()
      const waitBudget = Math.min(Math.max(100, deadline - Date.now()), this.connectTimeoutMs)
      log.info('dial.wait_relay name=%j peer=%s url=%s waitBudgetMs=%d', this.name, context.expectedPeer, client.urlInfo.canonicalUrl, waitBudget)
      try {
        await client.waitConnected(waitBudget, context.signal)
      } catch (error) {
        log.error('dial.failed name=%j peer=%s url=%s stage=relay_connect code=%s', this.name, context.expectedPeer, client.urlInfo.canonicalUrl, errorCode(error))
        throw error
      }
    }

    const remoteDerpKeyBytes = fromHex(parsed.nodeKey, DERP_KEY_BYTES)
    const sessionId = randomBytes(E2E_SESSION_ID_BYTES)
    const session = new DNDerpConnection({
      sessionId,
      initiator: true,
      relayUrl: client.urlInfo.originalUrl,
      localIdentity: context.localIdentity,
      localKey: this.context.localKey,
      localDerpKeyHex: this.localDerpKeyHex,
      remoteDerpKeyHex: parsed.nodeKey,
      expectedPeerId: context.expectedPeer,
      binding: context.binding,
      capabilities: this.capabilities,
      heartbeatIntervalMs: this.heartbeatIntervalMs,
      heartbeatTimeoutMs: this.heartbeatTimeoutMs,
      sendPacket: (packet) => {
        client.sendPacket(remoteDerpKeyBytes, packet)
      },
      onDispose: (sessionIdHex) => {
        this.sessions.delete(sessionIdHex)
      },
    })
    this.sessions.set(session.sessionIdHex, { connection: session, canonicalUrl: canonical })

    const remaining = Math.max(1, deadline - Date.now())
    const timer = setTimeout(() => {
      session.abort(new DNError('CONNECT_TIMEOUT', `DERP dial timed out via ${client.urlInfo.originalUrl}`))
    }, remaining)
    const onAbort = () => session.abort(new DNError('CANCELLED', 'DERP dial was cancelled'))
    context.signal?.addEventListener('abort', onAbort, { once: true })

    try {
      await session.startOutboundHandshake(context.signal)
      log.info('dial.connected name=%j peer=%s url=%s elapsedMs=%d', this.name, context.expectedPeer, client.urlInfo.canonicalUrl, Date.now() - startedAt)
      return session
    } catch (error) {
      log.error('dial.failed name=%j peer=%s url=%s stage=handshake code=%s', this.name, context.expectedPeer, client.urlInfo.canonicalUrl, errorCode(error))
      session.abort(error instanceof Error ? error : new Error(String(error)))
      throw error instanceof DNError
        ? error
        : new DNError('CONNECTION_FAILED', 'DERP dial failed', { cause: error })
    } finally {
      clearTimeout(timer)
      context.signal?.removeEventListener('abort', onAbort)
    }
  }

  private async syncClients(): Promise<void> {
    if (!this.keyPair) return
    const desired = this.derpUrls.map((url) => normalizeDerpUrl(url))
    const desiredSet = new Set(desired.map((info) => info.canonicalUrl))

    // Remove clients that are no longer configured
    const removed: DNDerpClient[] = []
    for (const [canonical, client] of this.clients) {
      if (!desiredSet.has(canonical)) {
        this.clients.delete(canonical)
        removed.push(client)
        for (const [sid, entry] of this.sessions) {
          if (entry.canonicalUrl === canonical) {
            this.sessions.delete(sid)
            entry.connection.abort(new DNError('PROVIDER_UNAVAILABLE', 'DERP relay URL was removed'))
          }
        }
      }
    }
    await Promise.allSettled(removed.map((client) => client.stop()))

    // Add newly configured clients (or replace if originalUrl string changed)
    this.clientOrder = []
    for (let index = 0; index < desired.length; index++) {
      const info = desired[index]!
      this.clientOrder.push(info.canonicalUrl)
      const existing = this.clients.get(info.canonicalUrl)
      if (existing && existing.urlInfo.originalUrl === info.originalUrl) {
        continue
      }
      if (existing) {
        await existing.stop()
      }
      const client = new DNDerpClient({
        url: info.originalUrl,
        keyPair: this.keyPair,
        preferred: index === 0,
        headers: this.headers,
        rejectUnauthorized: this.rejectUnauthorized,
        connectTimeoutMs: this.connectTimeoutMs,
        pingIntervalMs: this.pingIntervalMs,
        pingTimeoutMs: this.pingTimeoutMs,
        reconnectInitialDelayMs: this.reconnectInitialDelayMs,
        reconnectMaxDelayMs: this.reconnectMaxDelayMs,
        onPacket: (srcKey, packet) => this.handleDerpPacket(info.canonicalUrl, client, srcKey, packet),
        onPeerGone: (peerKey, reason) => this.handleDerpPeerGone(info.canonicalUrl, peerKey, reason),
        onStateChange: () => this.recomputePreferredClient(),
      })
      this.clients.set(info.canonicalUrl, client)
      client.start()
    }
    this.recomputePreferredClient()
  }

  private recomputePreferredClient(): void {
    // Prefer the highest-priority connected client; fallback to index 0 if none connected yet.
    let chosenCanonical: string | undefined
    for (const canonical of this.clientOrder) {
      const client = this.clients.get(canonical)
      if (client?.isConnected) {
        chosenCanonical = canonical
        break
      }
    }
    chosenCanonical ??= this.clientOrder[0]
    for (const [canonical, client] of this.clients) {
      client.setPreferred(canonical === chosenCanonical)
    }
  }

  private async stopAllClients(): Promise<void> {
    const all = [...this.clients.values()]
    this.clients.clear()
    this.clientOrder = []
    await Promise.allSettled(all.map((client) => client.stop()))
  }

  private async publishLocalEndpoints(): Promise<void> {
    const context = this.context
    if (!context || !this.localDerpKeyHex) return
    const addresses = this.getLocalAddresses()
    if (addresses.length === 0) {
      await this.endpointDispose?.()
      this.endpointDispose = undefined
      return
    }
    const endpoints: C.DNDeviceEndpoint[] = addresses.map((address) => ({
      transport: this.type,
      address,
    }))
    this.endpointDispose = context.publishEndpoints(endpoints)
  }

  private handleDerpPacket(
    canonicalUrl: string,
    client: DNDerpClient,
    srcKey: Uint8Array,
    packet: Uint8Array,
  ): void {
    try {
      if (!this.context || !this.localDerpKeyHex) return
      const parsed = parseOuterPacket(packet)
      if (!parsed) {
        const incompatible = detectIncompatibleOuterPacket(packet)
        if (incompatible) {
          log.error(
            'packet.incompatible_version url=%s magic=%s kind=0x%s',
            canonicalUrl,
            incompatible.magicText,
            incompatible.kind.toString(16),
          )
          if (incompatible.kind === OuterPacketKind.HandshakeHello) {
            try {
              const rejectPayload = Buffer.from(
                JSON.stringify({
                  kind: 'reject',
                  code: 'PROTOCOL_UNSUPPORTED',
                  message: `Incompatible DERP E2E framing version ${incompatible.magicText} (expected DND2 / AES-256-GCM)`,
                }),
                'utf8',
              )
              client.sendPacket(
                srcKey,
                encodeOuterPacketWithMagic(
                  incompatible.magic,
                  OuterPacketKind.HandshakeReject,
                  incompatible.sessionId,
                  rejectPayload,
                ),
              )
            } catch {
              // Best-effort version mismatch rejection
            }
          }
          return
        }
        log.debug('packet.ignored_non_dn url=%s bytes=%d', canonicalUrl, packet.byteLength)
        return
      }
      const srcKeyHex = toHex(srcKey)
      const existing = this.sessions.get(parsed.sessionIdHex)
      if (existing) {
        existing.connection.handleIncomingPacket(srcKeyHex, parsed)
        return
      }

      if (parsed.kind !== OuterPacketKind.HandshakeHello) {
        return
      }
      if (this.pendingInboundTimers.size >= this.maxPendingInbound) {
        log.debug('inbound.limit_reached url=%s max=%d', canonicalUrl, this.maxPendingInbound)
        return
      }

      const srcKeyCopy = Uint8Array.from(srcKey)
      const session = new DNDerpConnection({
        sessionId: parsed.sessionId,
        initiator: false,
        relayUrl: client.urlInfo.originalUrl,
        localIdentity: this.context.localIdentity,
        localKey: this.context.localKey,
        localDerpKeyHex: this.localDerpKeyHex,
        remoteDerpKeyHex: srcKeyHex,
        binding: { group: 'default', usage: 'shared' },
        capabilities: this.capabilities,
        heartbeatIntervalMs: this.heartbeatIntervalMs,
        heartbeatTimeoutMs: this.heartbeatTimeoutMs,
        sendPacket: (outPacket) => {
          client.sendPacket(srcKeyCopy, outPacket)
        },
        acceptInbound: async (conn) => {
          const ctx = this.context
          if (!ctx) throw new DNError('PROVIDER_UNAVAILABLE', 'DERP provider is not started')
          await ctx.accept(conn)
          this.clearPendingInboundTimer(conn.sessionIdHex)
        },
        onDispose: (sessionIdHex) => {
          this.clearPendingInboundTimer(sessionIdHex)
          this.sessions.delete(sessionIdHex)
        },
      })

      this.sessions.set(session.sessionIdHex, { connection: session, canonicalUrl })
      const timer = setTimeout(() => {
        try {
          this.pendingInboundTimers.delete(session.sessionIdHex)
          if (!session.isAuthenticated) {
            session.abort(new DNError('CONNECT_TIMEOUT', 'Inbound DERP handshake timed out'))
          }
        } catch (error) {
          log.error('inbound.timeout.failed url=%s code=%s', canonicalUrl, errorCode(error))
        }
      }, this._dialTimeoutMs)
      timer.unref?.()
      this.pendingInboundTimers.set(session.sessionIdHex, timer)

      session.handleIncomingPacket(srcKeyHex, parsed)
    } catch (error) {
      log.error('packet.dispatch.failed url=%s code=%s', canonicalUrl, errorCode(error))
    }
  }

  private handleDerpPeerGone(
    canonicalUrl: string,
    peerKey: Uint8Array,
    reason: DerpPeerGoneReasonCode,
  ): void {
    try {
      const peerKeyHex = toHex(peerKey)
      log.debug('peer.gone url=%s peerKey=%s reason=%d', canonicalUrl, peerKeyHex.slice(0, 12), reason)
      for (const entry of [...this.sessions.values()]) {
        if (entry.canonicalUrl === canonicalUrl && entry.connection.remoteDerpKey === peerKeyHex) {
          entry.connection.handlePeerGone(reason)
        }
      }
    } catch (error) {
      log.error('peer.gone.failed url=%s code=%s', canonicalUrl, errorCode(error))
    }
  }

  private clearPendingInboundTimer(sessionIdHex: string): void {
    const timer = this.pendingInboundTimers.get(sessionIdHex)
    if (timer) {
      clearTimeout(timer)
      this.pendingInboundTimers.delete(sessionIdHex)
    }
  }
}

function deduplicateDerpUrls(urls: readonly string[]): string[] {
  const seen = new Set<string>()
  const result: string[] = []
  for (const raw of urls) {
    const trimmed = raw.trim()
    if (!trimmed) continue
    try {
      const normalized = normalizeDerpUrl(trimmed)
      if (seen.has(normalized.canonicalUrl)) continue
      seen.add(normalized.canonicalUrl)
      result.push(normalized.originalUrl)
    } catch (error) {
      log.error('url.invalid value=%j code=%s', raw, errorCode(error))
    }
  }
  return result
}

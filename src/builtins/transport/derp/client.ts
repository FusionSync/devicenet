import { randomBytes } from 'node:crypto'
import http from 'node:http'
import https from 'node:https'
import type { Duplex } from 'node:stream'
import type { Socket } from 'node:net'
import { createLogger, errorCode } from '../../../internal/logger.js'
import { DNError } from '../../../errors.js'
import { DERP_KEY_BYTES, type DerpKeyPair, toHex } from './crypto.js'
import {
  DERP_PROTOCOL_VERSION,
  DerpFrameParser,
  DerpFrameType,
  type DerpPeerGoneReasonCode,
  type DerpServerInfoPayload,
  decodeDerpFrame,
  decodeServerInfoPayload,
  decodeServerKeyPayload,
  encodeClientInfoFrame,
  encodeNotePreferredFrame,
  encodePingFrame,
  encodePongFrame,
  encodeSendPacketFrame,
} from './protocol.js'

const log = createLogger('transport:derp:client')

export interface NormalizedDerpUrl {
  /** Exact configured URL string preserved for diagnostics and path.relayUrl. */
  readonly originalUrl: string
  /** Canonical comparison key (lowercase scheme/host, default port stripped, trailing slash trimmed). */
  readonly canonicalUrl: string
  /** Normalized HTTP(S) URL used for the actual HTTP/1.1 Upgrade request. */
  readonly requestUrl: URL
  readonly isTls: boolean
}

export function normalizeDerpUrl(rawUrl: string): NormalizedDerpUrl {
  const trimmed = rawUrl.trim()
  if (trimmed.length === 0) {
    throw new DNError('ENDPOINT_INVALID', 'DERP URL must be non-empty')
  }
  let parsed: URL
  try {
    parsed = new URL(trimmed)
  } catch (error) {
    throw new DNError('ENDPOINT_INVALID', `Invalid DERP URL: ${rawUrl}`, { cause: error })
  }

  const scheme = parsed.protocol.toLowerCase()
  let isTls: boolean
  if (scheme === 'http:' || scheme === 'ws:') {
    isTls = false
  } else if (scheme === 'https:' || scheme === 'wss:') {
    isTls = true
  } else {
    throw new DNError('ENDPOINT_INVALID', `Unsupported DERP URL scheme: ${parsed.protocol}`)
  }

  const requestUrl = new URL(parsed.toString())
  requestUrl.protocol = isTls ? 'https:' : 'http:'
  if (requestUrl.pathname === '/' || requestUrl.pathname === '') {
    requestUrl.pathname = '/derp'
  } else if (requestUrl.pathname.length > 1 && requestUrl.pathname.endsWith('/')) {
    requestUrl.pathname = requestUrl.pathname.replace(/\/+$/, '')
  }

  const host = requestUrl.hostname.toLowerCase()
  const defaultPort = isTls ? '443' : '80'
  const port = requestUrl.port && requestUrl.port !== defaultPort ? `:${requestUrl.port}` : ''
  const canonicalUrl = `${isTls ? 'https' : 'http'}://${host}${port}${requestUrl.pathname}${requestUrl.search}`

  return {
    originalUrl: trimmed,
    canonicalUrl,
    requestUrl,
    isTls,
  }
}

export interface DNDerpClientOptions {
  readonly url: string
  readonly keyPair: DerpKeyPair
  readonly preferred?: boolean
  readonly headers?: Readonly<Record<string, string>>
  readonly rejectUnauthorized?: boolean
  readonly connectTimeoutMs?: number
  readonly pingIntervalMs?: number
  readonly pingTimeoutMs?: number
  readonly reconnectInitialDelayMs?: number
  readonly reconnectMaxDelayMs?: number
  readonly onPacket?: (srcKey: Uint8Array, packet: Uint8Array) => void
  readonly onPeerGone?: (peerKey: Uint8Array, reason: DerpPeerGoneReasonCode) => void
  readonly onPeerPresent?: (peerKey: Uint8Array) => void
  readonly onStateChange?: (connected: boolean) => void
  readonly onHealth?: (problem: string) => void
}

export type DNDerpClientState = 'stopped' | 'connecting' | 'connected' | 'reconnecting'

interface PendingPing {
  readonly payloadHex: string
  readonly sentAt: number
  readonly timer: ReturnType<typeof setTimeout>
  readonly resolve: (rttMs: number) => void
  readonly reject: (error: Error) => void
}

export class DNDerpClient {
  readonly urlInfo: NormalizedDerpUrl
  private readonly keyPair: DerpKeyPair
  private readonly headers: Readonly<Record<string, string>>
  private readonly rejectUnauthorized: boolean
  private readonly connectTimeoutMs: number
  private readonly pingIntervalMs: number
  private readonly pingTimeoutMs: number
  private readonly reconnectInitialDelayMs: number
  private readonly reconnectMaxDelayMs: number
  private readonly onPacket: ((srcKey: Uint8Array, packet: Uint8Array) => void) | undefined
  private readonly onPeerGone: ((peerKey: Uint8Array, reason: DerpPeerGoneReasonCode) => void) | undefined
  private readonly onPeerPresent: ((peerKey: Uint8Array) => void) | undefined
  private readonly onStateChange: ((connected: boolean) => void) | undefined
  private readonly onHealth: ((problem: string) => void) | undefined

  private preferred: boolean
  private _state: DNDerpClientState = 'stopped'
  private running = false
  private generation = 0
  private socket: Duplex | undefined
  private serverPublicKey: Uint8Array | undefined
  private serverInfo: DerpServerInfoPayload | undefined
  private reconnectAttempts = 0
  private reconnectTimer: ReturnType<typeof setTimeout> | undefined
  private pingIntervalTimer: ReturnType<typeof setInterval> | undefined
  private pendingPings = new Map<string, PendingPing>()
  private connectWaiters = new Set<{ resolve: () => void; reject: (error: Error) => void }>()
  private lastRttMs: number | undefined
  private lastError: Error | undefined

  constructor(options: DNDerpClientOptions) {
    this.urlInfo = normalizeDerpUrl(options.url)
    this.keyPair = options.keyPair
    this.preferred = options.preferred === true
    this.headers = options.headers ? { ...options.headers } : {}
    this.rejectUnauthorized = options.rejectUnauthorized ?? true
    this.connectTimeoutMs = options.connectTimeoutMs ?? 10_000
    this.pingIntervalMs = options.pingIntervalMs ?? 25_000
    this.pingTimeoutMs = options.pingTimeoutMs ?? 10_000
    this.reconnectInitialDelayMs = options.reconnectInitialDelayMs ?? 300
    this.reconnectMaxDelayMs = options.reconnectMaxDelayMs ?? 15_000
    this.onPacket = options.onPacket
    this.onPeerGone = options.onPeerGone
    this.onPeerPresent = options.onPeerPresent
    this.onStateChange = options.onStateChange
    this.onHealth = options.onHealth
  }

  get state(): DNDerpClientState {
    return this._state
  }

  get isConnected(): boolean {
    return this._state === 'connected' && this.socket !== undefined && !this.socket.destroyed
  }

  get rttMs(): number | undefined {
    return this.lastRttMs
  }

  get remoteServerPublicKey(): Uint8Array | undefined {
    return this.serverPublicKey ? Uint8Array.from(this.serverPublicKey) : undefined
  }

  get remoteServerInfo(): DerpServerInfoPayload | undefined {
    return this.serverInfo ? { ...this.serverInfo } : undefined
  }

  start(): void {
    if (this.running) return
    this.running = true
    this.reconnectAttempts = 0
    void this.connectLoop().catch((error) => {
      log.error('connectLoop.unhandled url=%s code=%s', this.urlInfo.canonicalUrl, errorCode(error))
    })
  }

  async stop(): Promise<void> {
    if (!this.running && this._state === 'stopped') return
    this.running = false
    this.generation += 1
    this.clearTimers()
    this.rejectPendingPings(new DNError('PROVIDER_UNAVAILABLE', 'DERP client stopped'))
    this.rejectConnectWaiters(new DNError('PROVIDER_UNAVAILABLE', 'DERP client stopped'))
    const sock = this.socket
    this.socket = undefined
    const wasConnected = this._state === 'connected'
    this._state = 'stopped'
    if (sock && !sock.destroyed) {
      sock.destroy()
    }
    if (wasConnected) {
      this.onStateChange?.(false)
    }
  }

  setPreferred(preferred: boolean): void {
    if (this.preferred === preferred) return
    this.preferred = preferred
    if (this.isConnected && this.socket) {
      try {
        this.socket.write(encodeNotePreferredFrame(preferred))
      } catch (error) {
        log.debug('notePreferred.failed url=%s code=%s', this.urlInfo.canonicalUrl, errorCode(error))
      }
    }
  }

  /**
   * Cancels any pending reconnect backoff timer and immediately initiates a fresh
   * connection attempt if the client is running and currently disconnected.
   */
  triggerReconnectNow(): void {
    if (!this.running || this.isConnected || !this.reconnectTimer) return
    clearTimeout(this.reconnectTimer)
    this.reconnectTimer = undefined
    this.reconnectAttempts = 0
    log.info('connect.nudge url=%s', this.urlInfo.canonicalUrl)
    void this.connectLoop().catch((error) => {
      log.error('connectLoop.unhandled url=%s code=%s', this.urlInfo.canonicalUrl, errorCode(error))
    })
  }

  async waitConnected(timeoutMs = this.connectTimeoutMs, signal?: AbortSignal): Promise<void> {
    if (this.isConnected) return
    if (!this.running) {
      throw new DNError('PROVIDER_UNAVAILABLE', 'DERP client is not started')
    }
    if (signal?.aborted) {
      throw new DNError('CANCELLED', 'DERP connection wait was cancelled')
    }
    this.triggerReconnectNow()
    return new Promise<void>((resolve, reject) => {
      let settled = false
      const waiter = {
        resolve: () => {
          if (settled) return
          settled = true
          cleanup()
          resolve()
        },
        reject: (error: Error) => {
          if (settled) return
          settled = true
          cleanup()
          reject(error)
        },
      }
      const onAbort = () => waiter.reject(new DNError('CANCELLED', 'DERP connection wait was cancelled'))
      const timer = setTimeout(() => {
        waiter.reject(new DNError(
          'CONNECT_TIMEOUT',
          `Timed out connecting to DERP relay ${this.urlInfo.originalUrl}${this.lastError ? `: ${this.lastError.message}` : ''}`,
        ))
      }, Math.max(1, timeoutMs))
      const cleanup = () => {
        clearTimeout(timer)
        signal?.removeEventListener('abort', onAbort)
        this.connectWaiters.delete(waiter)
      }
      signal?.addEventListener('abort', onAbort, { once: true })
      this.connectWaiters.add(waiter)
      if (this.isConnected) {
        waiter.resolve()
      }
    })
  }

  sendPacket(dstKey: Uint8Array, packet: Uint8Array): boolean {
    if (!this.isConnected || !this.socket) {
      throw new DNError('CONNECTION_LOST', `DERP client is not connected to ${this.urlInfo.originalUrl}`)
    }
    if (dstKey.byteLength !== DERP_KEY_BYTES) {
      throw new DNError('FRAME_INVALID', 'DERP destination key must be 32 bytes')
    }
    const frame = encodeSendPacketFrame(dstKey, packet)
    return this.socket.write(frame)
  }

  async ping(timeoutMs = this.pingTimeoutMs): Promise<number> {
    if (!this.isConnected || !this.socket) {
      throw new DNError('CONNECTION_LOST', 'DERP client is not connected')
    }
    const payload = randomBytes(8)
    const payloadHex = toHex(payload)
    const sentAt = Date.now()
    return new Promise<number>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pendingPings.delete(payloadHex)
        reject(new DNError('CONNECT_TIMEOUT', 'DERP ping timed out'))
      }, Math.max(100, timeoutMs))
      this.pendingPings.set(payloadHex, { payloadHex, sentAt, timer, resolve, reject })
      try {
        this.socket!.write(encodePingFrame(payload))
      } catch (error) {
        clearTimeout(timer)
        this.pendingPings.delete(payloadHex)
        reject(error instanceof Error ? error : new Error(String(error)))
      }
    })
  }

  private async connectLoop(): Promise<void> {
    const gen = ++this.generation
    if (!this.running) return
    this._state = this.reconnectAttempts === 0 ? 'connecting' : 'reconnecting'
    try {
      const { socket, head, serverPubKeyHeader } = await this.performHttpUpgrade(gen)
      if (!this.running || this.generation !== gen) {
        socket.destroy()
        return
      }
      await this.runSession(gen, socket, head, serverPubKeyHeader)
    } catch (error) {
      const err = error instanceof Error ? error : new Error(String(error))
      this.lastError = err
      log.debug('connect.failed url=%s code=%s message=%s', this.urlInfo.canonicalUrl, errorCode(err), err.message)
    }

    if (!this.running || this.generation !== gen) return
    this.scheduleReconnect(gen)
  }

  private performHttpUpgrade(gen: number): Promise<{
    socket: Duplex
    head: Buffer
    serverPubKeyHeader?: string
  }> {
    const { requestUrl, isTls } = this.urlInfo
    const path = `${requestUrl.pathname}${requestUrl.search}`
    const port = requestUrl.port ? Number(requestUrl.port) : (isTls ? 443 : 80)

    return new Promise((resolve, reject) => {
      let settled = false
      const finish = (err?: Error, value?: { socket: Duplex; head: Buffer; serverPubKeyHeader?: string }) => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        if (err) reject(err)
        else resolve(value!)
      }

      const headers: Record<string, string> = {
        ...this.headers,
        Upgrade: 'DERP',
        Connection: 'Upgrade',
      }

      const requestOptions: https.RequestOptions = {
        protocol: requestUrl.protocol,
        hostname: requestUrl.hostname,
        port,
        path,
        method: 'GET',
        headers,
        agent: false,
        ...(isTls ? { rejectUnauthorized: this.rejectUnauthorized } : {}),
      }

      const req = isTls ? https.request(requestOptions) : http.request(requestOptions)

      const timer = setTimeout(() => {
        req.destroy(new DNError('CONNECT_TIMEOUT', `DERP HTTP upgrade timed out for ${this.urlInfo.originalUrl}`))
      }, Math.max(100, this.connectTimeoutMs))

      req.once('upgrade', (res, socket, head) => {
        try {
          if (!this.running || this.generation !== gen) {
            socket.destroy()
            finish(new DNError('CANCELLED', 'DERP client stopped during upgrade'))
            return
          }
          if (res.statusCode !== 101) {
            socket.destroy()
            finish(new DNError('CONNECTION_FAILED', `DERP upgrade rejected with HTTP ${res.statusCode ?? 0}`))
            return
          }
          const rawSocket = socket as Socket
          if (typeof rawSocket.setNoDelay === 'function') rawSocket.setNoDelay(true)
          if (typeof rawSocket.setKeepAlive === 'function') rawSocket.setKeepAlive(true, 30_000)
          const headerPub = res.headers['derp-public-key']
          const serverPubKeyHeader = typeof headerPub === 'string' ? headerPub.trim().toLowerCase() : undefined
          finish(undefined, { socket, head, ...(serverPubKeyHeader ? { serverPubKeyHeader } : {}) })
        } catch (error) {
          socket.destroy()
          finish(error instanceof Error ? error : new Error(String(error)))
        }
      })

      req.once('response', (res) => {
        const chunks: Buffer[] = []
        res.on('data', (chunk: Buffer) => {
          if (chunks.length < 4) chunks.push(chunk)
        })
        res.once('end', () => {
          const body = Buffer.concat(chunks).toString('utf8').trim().slice(0, 200)
          finish(new DNError(
            'CONNECTION_FAILED',
            `DERP endpoint returned HTTP ${res.statusCode ?? 0} instead of 101 Switching Protocols${body ? `: ${body}` : ''}`,
          ))
        })
      })

      req.once('error', (error) => {
        finish(error instanceof DNError ? error : new DNError('CONNECTION_FAILED', `DERP HTTP upgrade failed: ${error.message}`, { cause: error }))
      })

      req.end()
    })
  }

  private runSession(
    gen: number,
    socket: Duplex,
    head: Buffer,
    serverPubKeyHeader?: string,
  ): Promise<void> {
    return new Promise<void>((resolveSession) => {
      const parser = new DerpFrameParser()
      let stage: 'await-server-key' | 'await-server-info' | 'ready' = 'await-server-key'
      let closed = false
      let handshakeTimer: ReturnType<typeof setTimeout> | undefined

      const teardown = (reason?: Error) => {
        if (closed) return
        closed = true
        if (handshakeTimer) clearTimeout(handshakeTimer)
        handshakeTimer = undefined
        this.clearPingInterval()
        this.rejectPendingPings(reason ?? new DNError('CONNECTION_LOST', 'DERP connection closed'))
        const wasConnected = this._state === 'connected'
        if (this.socket === socket) {
          this.socket = undefined
        }
        if (this.running && this.generation === gen) {
          this._state = 'reconnecting'
        }
        if (!socket.destroyed) {
          socket.destroy()
        }
        if (wasConnected) {
          log.info('session.disconnected url=%s reason=%s', this.urlInfo.canonicalUrl, reason?.message ?? 'eof')
          this.onStateChange?.(false)
        }
        resolveSession()
      }

      handshakeTimer = setTimeout(() => {
        teardown(new DNError('CONNECT_TIMEOUT', 'DERP v2 handshake timed out'))
      }, Math.max(100, this.connectTimeoutMs))

      const handleData = (chunk: Buffer) => {
        if (closed || !this.running || this.generation !== gen) return
        try {
          const frames = parser.push(chunk)
          for (const raw of frames) {
            if (stage === 'await-server-key') {
              if (raw.type !== DerpFrameType.ServerKey) {
                throw new DNError('FRAME_INVALID', `Expected DERP FrameServerKey (0x01), got 0x${raw.type.toString(16)}`)
              }
              const serverKey = decodeServerKeyPayload(raw.payload)
              if (serverPubKeyHeader && /^[0-9a-f]{64}$/.test(serverPubKeyHeader) && toHex(serverKey) !== serverPubKeyHeader) {
                throw new DNError('IDENTITY_MISMATCH', 'DERP FrameServerKey does not match Derp-Public-Key header')
              }
              this.serverPublicKey = serverKey
              const clientInfoFrame = encodeClientInfoFrame(
                this.keyPair.publicKey,
                serverKey,
                this.keyPair.secretKey,
                { version: DERP_PROTOCOL_VERSION, canAckPings: true },
              )
              socket.write(clientInfoFrame)
              stage = 'await-server-info'
              continue
            }

            if (stage === 'await-server-info') {
              if (raw.type !== DerpFrameType.ServerInfo) {
                throw new DNError('FRAME_INVALID', `Expected DERP FrameServerInfo (0x03), got 0x${raw.type.toString(16)}`)
              }
              const serverInfo = decodeServerInfoPayload(raw.payload, this.serverPublicKey!, this.keyPair.secretKey)
              this.serverInfo = serverInfo
              stage = 'ready'
              if (handshakeTimer) {
                clearTimeout(handshakeTimer)
                handshakeTimer = undefined
              }
              this.socket = socket
              this._state = 'connected'
              this.reconnectAttempts = 0
              this.lastError = undefined
              if (this.preferred) {
                socket.write(encodeNotePreferredFrame(true))
              }
              this.startPingInterval(gen)
              log.info('session.connected url=%s serverKey=%s', this.urlInfo.canonicalUrl, toHex(this.serverPublicKey!).slice(0, 12))
              this.resolveConnectWaiters()
              this.onStateChange?.(true)
              continue
            }

            const decoded = decodeDerpFrame(raw)
            this.handleReadyFrame(decoded, socket, gen, teardown)
          }
        } catch (error) {
          const failure = error instanceof Error ? error : new Error(String(error))
          this.lastError = failure
          teardown(failure)
        }
      }

      socket.on('data', handleData)
      socket.once('error', (error) => {
        this.lastError = error
        teardown(error)
      })
      socket.once('close', () => teardown())
      socket.once('end', () => teardown())

      if (head.byteLength > 0) {
        handleData(head)
      }
    })
  }

  private handleReadyFrame(
    frame: ReturnType<typeof decodeDerpFrame>,
    socket: Duplex,
    gen: number,
    teardown: (reason?: Error) => void,
  ): void {
    switch (frame.kind) {
      case 'recv-packet':
        try {
          this.onPacket?.(frame.srcKey, frame.packet)
        } catch (error) {
          log.error('callback.onPacket.failed url=%s code=%s', this.urlInfo.canonicalUrl, errorCode(error))
        }
        return
      case 'ping':
        if (!socket.destroyed) {
          socket.write(encodePongFrame(frame.data))
        }
        return
      case 'pong': {
        const key = toHex(frame.data)
        const pending = this.pendingPings.get(key)
        if (pending) {
          clearTimeout(pending.timer)
          this.pendingPings.delete(key)
          const rtt = Math.max(0, Date.now() - pending.sentAt)
          this.lastRttMs = rtt
          pending.resolve(rtt)
        }
        return
      }
      case 'keep-alive':
        return
      case 'peer-gone':
        try {
          this.onPeerGone?.(frame.peerKey, frame.reason)
        } catch (error) {
          log.error('callback.onPeerGone.failed url=%s code=%s', this.urlInfo.canonicalUrl, errorCode(error))
        }
        return
      case 'peer-present':
        try {
          this.onPeerPresent?.(frame.peerKey)
        } catch (error) {
          log.error('callback.onPeerPresent.failed url=%s code=%s', this.urlInfo.canonicalUrl, errorCode(error))
        }
        return
      case 'health':
        if (frame.problem) {
          log.error('server.health url=%s problem=%s', this.urlInfo.canonicalUrl, frame.problem)
        }
        try {
          this.onHealth?.(frame.problem)
        } catch (error) {
          log.error('callback.onHealth.failed url=%s code=%s', this.urlInfo.canonicalUrl, errorCode(error))
        }
        return
      case 'restarting': {
        log.info('server.restarting url=%s reconnectInMs=%d tryForMs=%d', this.urlInfo.canonicalUrl, frame.reconnectInMs, frame.tryForMs)
        const delayMs = Math.max(100, frame.reconnectInMs)
        teardown(new DNError('CONNECTION_LOST', 'DERP server is restarting'))
        if (this.running && this.generation === gen) {
          this.scheduleReconnect(gen, delayMs)
        }
        return
      }
      case 'unknown':
        log.debug('frame.unknown url=%s type=0x%s', this.urlInfo.canonicalUrl, frame.type.toString(16))
        return
    }
  }

  private startPingInterval(gen: number): void {
    this.clearPingInterval()
    if (this.pingIntervalMs <= 0) return
    this.pingIntervalTimer = setInterval(() => {
      if (!this.running || this.generation !== gen || !this.isConnected) return
      void this.ping().catch((error) => {
        if (!this.running || this.generation !== gen) return
        log.debug('ping.failed url=%s code=%s', this.urlInfo.canonicalUrl, errorCode(error))
        if (this.socket && !this.socket.destroyed) {
          this.socket.destroy(error instanceof Error ? error : new Error(String(error)))
        }
      })
    }, this.pingIntervalMs)
    this.pingIntervalTimer.unref?.()
  }

  private scheduleReconnect(gen: number, explicitDelayMs?: number): void {
    if (!this.running || this.generation !== gen) return
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer)
      this.reconnectTimer = undefined
    }
    const baseDelay = explicitDelayMs ?? Math.min(
      this.reconnectMaxDelayMs,
      this.reconnectInitialDelayMs * (2 ** Math.min(this.reconnectAttempts, 10)),
    )
    const jitter = explicitDelayMs !== undefined ? 0 : Math.floor(Math.random() * Math.min(250, baseDelay * 0.25))
    this.reconnectAttempts += 1
    this._state = 'reconnecting'
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = undefined
      if (!this.running || this.generation !== gen) return
      void this.connectLoop().catch((error) => {
        log.error('connectLoop.unhandled url=%s code=%s', this.urlInfo.canonicalUrl, errorCode(error))
      })
    }, Math.max(50, baseDelay + jitter))
    this.reconnectTimer.unref?.()
  }

  private resolveConnectWaiters(): void {
    for (const waiter of [...this.connectWaiters]) {
      waiter.resolve()
    }
  }

  private rejectConnectWaiters(error: Error): void {
    for (const waiter of [...this.connectWaiters]) {
      waiter.reject(error)
    }
  }

  private rejectPendingPings(error: Error): void {
    for (const pending of this.pendingPings.values()) {
      clearTimeout(pending.timer)
      pending.reject(error)
    }
    this.pendingPings.clear()
  }

  private clearPingInterval(): void {
    if (this.pingIntervalTimer) {
      clearInterval(this.pingIntervalTimer)
      this.pingIntervalTimer = undefined
    }
  }

  private clearTimers(): void {
    this.clearPingInterval()
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer)
      this.reconnectTimer = undefined
    }
  }
}

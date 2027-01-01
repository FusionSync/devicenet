import { randomBytes, randomUUID } from 'node:crypto'
import { Duplex } from 'node:stream'
import type * as C from '../../../contracts/index.js'
import { DNError } from '../../../errors.js'
import { createLogger, errorCode } from '../../../internal/logger.js'
import {
  E2E_PROTOCOL_VERSION,
  E2E_SESSION_ID_BYTES,
  type DerpE2ECrypto,
  type DerpKeyPair,
  type E2ESessionKeys,
  canonicalJson,
  computeE2ETranscriptHash,
  computeX25519SharedSecret,
  deriveE2ESessionKeys,
  fromBase64Url,
  generateEphemeralX25519KeyPair,
  openE2EFrame,
  sealE2EFrame,
  toBase64Url,
  toHex,
  verifyDeviceIdentity,
  verifyEd25519Signature,
} from './crypto.js'
import { DERP_MAX_PACKET_SIZE, type DerpPeerGoneReasonCode } from './protocol.js'

const log = createLogger('transport:derp:session')

/** Legacy v1 DERP E2E outer packet magic ("DND1", ChaCha20-Poly1305). */
export const OUTER_MAGIC_V1 = Uint8Array.from([0x44, 0x4e, 0x44, 0x31])
/** Current v2 DERP E2E outer packet magic ("DND2", AES-256-GCM). */
export const OUTER_MAGIC = Uint8Array.from([0x44, 0x4e, 0x44, 0x32])
export const OUTER_HEADER_BYTES = 4 + 1 + E2E_SESSION_ID_BYTES // 21 bytes

export const OuterPacketKind = {
  HandshakeHello: 0x01,
  HandshakeAck: 0x02,
  Data: 0x03,
  Ack: 0x04,
  HandshakeReject: 0x05,
} as const

const InnerFrameType = {
  Confirm: 0x01,
  Accepted: 0x02,
  Rejected: 0x03,
  StreamOpen: 0x10,
  StreamOpenOk: 0x11,
  StreamOpenReject: 0x12,
  StreamData: 0x13,
  StreamWindow: 0x14,
  StreamFin: 0x15,
  StreamRst: 0x16,
  ConnPing: 0x20,
  ConnPong: 0x21,
  ConnClose: 0x22,
  ConnAbort: 0x23,
} as const

// Sized safely under Tailscale derper's perClientSendQueueDepth (32) and MaxPacketSize (64 KiB).
const MAX_STREAM_CHUNK_BYTES = 16 * 1024
const MAX_IN_FLIGHT_PACKETS = 12
const MAX_OUT_OF_ORDER_BUFFER = 64
const MAX_TX_QUEUE_FRAMES = 512
const STREAM_INITIAL_WINDOW = 256 * 1024
const STREAM_WINDOW_UPDATE_THRESHOLD = 64 * 1024
const STREAM_MAX_READ_BUFFER = 512 * 1024
const RETRANSMIT_TICK_MS = 40
const RETRANSMIT_INITIAL_RTO_MS = 150
const RETRANSMIT_MAX_RTO_MS = 1_500
const RETRANSMIT_MAX_ATTEMPTS = 15
const ACK_DELAY_MS = 8
const ACK_EVERY_N_PACKETS = 4
const HANDSHAKE_RESEND_MS = 350
const MAX_HANDSHAKE_JSON_BYTES = 8 * 1024

export interface DerpHelloMessage {
  readonly kind: 'hello'
  readonly version: number
  readonly sessionId: string
  readonly ephPub: string
  readonly nonce: string
  readonly id: string
  readonly publicKey: string
  readonly derpKey: string
  readonly group: string
  readonly usage: C.ConnectionUsage
  readonly signature: string
}

export interface DerpAckMessage {
  readonly kind: 'ack'
  readonly version: number
  readonly sessionId: string
  readonly ephPub: string
  readonly nonce: string
  readonly remoteNonce: string
  readonly id: string
  readonly publicKey: string
  readonly derpKey: string
  readonly transcript: string
  readonly signature: string
}

export interface DerpHandshakeRejectMessage {
  readonly kind: 'reject'
  readonly code: C.DNErrorCode
  readonly message: string
}

export interface ParsedOuterPacket {
  readonly kind: number
  readonly sessionId: Uint8Array
  readonly sessionIdHex: string
  readonly body: Uint8Array
}

export function parseOuterPacket(raw: Uint8Array): ParsedOuterPacket | undefined {
  if (raw.byteLength < OUTER_HEADER_BYTES) return undefined
  for (let i = 0; i < OUTER_MAGIC.byteLength; i++) {
    if (raw[i] !== OUTER_MAGIC[i]) return undefined
  }
  const kind = raw[4]!
  const sessionId = Uint8Array.from(raw.subarray(5, 5 + E2E_SESSION_ID_BYTES))
  const body = raw.subarray(OUTER_HEADER_BYTES)
  return {
    kind,
    sessionId,
    sessionIdHex: toHex(sessionId),
    body,
  }
}

export interface IncompatibleOuterPacket {
  readonly magic: Uint8Array
  readonly magicText: string
  readonly kind: number
  readonly sessionId: Uint8Array
  readonly sessionIdHex: string
}

export function detectIncompatibleOuterPacket(raw: Uint8Array): IncompatibleOuterPacket | undefined {
  if (raw.byteLength < OUTER_HEADER_BYTES) return undefined
  // Check "DND" prefix with a version byte other than current OUTER_MAGIC[3].
  if (raw[0] !== 0x44 || raw[1] !== 0x4e || raw[2] !== 0x44 || raw[3] === OUTER_MAGIC[3]) {
    return undefined
  }
  const magic = Uint8Array.from(raw.subarray(0, 4))
  const kind = raw[4]!
  const sessionId = Uint8Array.from(raw.subarray(5, 5 + E2E_SESSION_ID_BYTES))
  return {
    magic,
    magicText: Buffer.from(magic).toString('ascii'),
    kind,
    sessionId,
    sessionIdHex: toHex(sessionId),
  }
}

export function encodeOuterPacketWithMagic(
  magic: Uint8Array,
  kind: number,
  sessionId: Uint8Array,
  body: Uint8Array,
): Buffer {
  const out = Buffer.allocUnsafe(OUTER_HEADER_BYTES + body.byteLength)
  out.set(magic, 0)
  out[4] = kind & 0xff
  out.set(sessionId, 5)
  out.set(body, OUTER_HEADER_BYTES)
  if (out.byteLength > DERP_MAX_PACKET_SIZE) {
    throw new DNError('MESSAGE_TOO_LARGE', `DERP outer packet (${out.byteLength}B) exceeds 64 KiB limit`)
  }
  return out
}

export function encodeOuterPacket(kind: number, sessionId: Uint8Array, body: Uint8Array): Buffer {
  return encodeOuterPacketWithMagic(OUTER_MAGIC, kind, sessionId, body)
}

export interface DNDerpConnectionOptions {
  readonly sessionId: Uint8Array
  readonly initiator: boolean
  readonly relayUrl: string
  readonly localIdentity: C.DNDeviceIdentity
  readonly localKey: C.DNIdentityKeyHolder
  readonly localDerpKeyHex: string
  readonly remoteDerpKeyHex: string
  readonly expectedPeerId?: C.DeviceId
  readonly binding: C.DNConnectionBinding
  readonly capabilities: C.DNTransportCapabilities
  readonly heartbeatIntervalMs?: number
  readonly heartbeatTimeoutMs?: number
  readonly sendPacket: (packet: Uint8Array) => void
  readonly acceptInbound?: (connection: DNDerpConnection) => Promise<void>
  readonly onDispose: (sessionIdHex: string) => void
  readonly e2eCrypto?: DerpE2ECrypto
}

interface InFlightPacket {
  readonly seq: number
  readonly wire: Buffer
  readonly sentAt: number
  nextRetryAt: number
  rtoMs: number
  attempts: number
  dupAcks: number
}

interface PendingStreamOpen {
  readonly protocol: C.ProtocolId
  readonly resolve: (stream: C.DNChannelIO) => void
  readonly reject: (error: Error) => void
  readonly signal?: AbortSignal
  readonly onAbort?: () => void
  readonly timer?: ReturnType<typeof setTimeout>
}

interface StreamEntry {
  readonly streamId: number
  stream?: DNDerpChannelIO
  pending?: PendingStreamOpen
  opened: boolean
  localEnded: boolean
  remoteEnded: boolean
  sendWindow: number
  windowWaiters: Array<{ resolve: () => void; reject: (error: Error) => void }>
  unackedReadBytes: number
  readPaused: boolean
}

export class DNDerpConnection implements C.DNTransportConnection {
  readonly id: string
  readonly sessionId: Uint8Array
  readonly sessionIdHex: string
  readonly capabilities: C.DNTransportCapabilities
  readonly closed: Promise<C.CloseInfo>
  binding: C.DNConnectionBinding
  remoteIdentity!: C.DNDeviceIdentity

  private readonly initiator: boolean
  private readonly relayUrl: string
  private readonly localIdentity: C.DNDeviceIdentity
  private readonly localKey: C.DNIdentityKeyHolder
  private readonly localDerpKeyHex: string
  private readonly remoteDerpKeyHex: string
  private readonly expectedPeerId: C.DeviceId | undefined
  private readonly sendPacketFn: (packet: Uint8Array) => void
  private readonly acceptInboundFn: ((connection: DNDerpConnection) => Promise<void>) | undefined
  private readonly onDisposeFn: (sessionIdHex: string) => void
  private readonly e2eCrypto: DerpE2ECrypto
  private readonly heartbeatIntervalMs: number
  private readonly heartbeatTimeoutMs: number

  private currentPath: C.DNConnectionPathInfo
  private readonly pathListeners = new Set<(path: C.DNConnectionPathInfo) => void>()
  private streamHandler: C.DNInboundChannelHandler | undefined
  private readonly inboundController = new AbortController()

  private readonly authenticated: Promise<void>
  private resolveAuthenticated!: () => void
  private rejectAuthenticated!: (error: Error) => void
  private resolveClosed!: (reason: C.CloseInfo) => void
  private authenticatedState = false
  private closing = false
  private closedSettled = false

  // Handshake state
  private readonly localEph: DerpKeyPair = generateEphemeralX25519KeyPair()
  private readonly localNonce: string = toBase64Url(randomBytes(18))
  private handshakeResendTimer: ReturnType<typeof setInterval> | undefined
  private cachedAckWire: Buffer | undefined
  private transcriptHash: Uint8Array | undefined
  private keys: E2ESessionKeys | undefined
  private confirmReceived = false

  // Reliable ARQ state
  private nextTxSeq = 0
  private nextAckSeq = 0
  private expectedRxSeq = 1
  private readonly txQueue: Array<{ innerType: number; body: Uint8Array }> = []
  private readonly txSpaceWaiters: Array<() => void> = []
  private readonly inFlight = new Map<number, InFlightPacket>()
  private readonly rxReorder = new Map<number, { piggybackAck: number; innerType: number; body: Uint8Array }>()
  private retransmitTimer: ReturnType<typeof setInterval> | undefined
  private ackDelayTimer: ReturnType<typeof setTimeout> | undefined
  private packetsSinceAck = 0
  private txDrainWaiters: Array<() => void> = []

  // Heartbeat state
  private heartbeatTimer: ReturnType<typeof setInterval> | undefined
  private pendingPing: { tokenHex: string; sentAt: number; timer: ReturnType<typeof setTimeout> } | undefined

  // Multiplexed streams
  private nextStreamId: number
  private readonly streams = new Map<number, StreamEntry>()
  private dedicatedStreamOpened = false

  constructor(options: DNDerpConnectionOptions) {
    this.sessionId = Uint8Array.from(options.sessionId)
    this.sessionIdHex = toHex(this.sessionId)
    this.id = `derp:${this.sessionIdHex.slice(0, 16)}:${randomUUID().slice(0, 8)}`
    this.initiator = options.initiator
    this.relayUrl = options.relayUrl
    this.localIdentity = options.localIdentity
    this.localKey = options.localKey
    this.localDerpKeyHex = options.localDerpKeyHex
    this.remoteDerpKeyHex = options.remoteDerpKeyHex
    this.expectedPeerId = options.expectedPeerId
    this.binding = { ...options.binding }
    this.capabilities = { ...options.capabilities }
    this.sendPacketFn = options.sendPacket
    this.acceptInboundFn = options.acceptInbound
    this.onDisposeFn = options.onDispose
    this.e2eCrypto = options.e2eCrypto ?? { seal: sealE2EFrame, open: openE2EFrame }
    this.heartbeatIntervalMs = options.heartbeatIntervalMs ?? 20_000
    this.heartbeatTimeoutMs = options.heartbeatTimeoutMs ?? 10_000
    this.nextStreamId = options.initiator ? 1 : 2
    this.currentPath = {
      kind: 'relay',
      mechanism: 'derp',
      route: 'derp',
      relayUrl: this.relayUrl,
    }
    this.closed = new Promise<C.CloseInfo>((resolve) => {
      this.resolveClosed = resolve
    })
    this.authenticated = new Promise<void>((resolve, reject) => {
      this.resolveAuthenticated = resolve
      this.rejectAuthenticated = reject
    })
    this.authenticated.catch(() => {})
  }

  get path(): C.DNConnectionPathInfo {
    return { ...this.currentPath }
  }

  get remoteDerpKey(): string {
    return this.remoteDerpKeyHex
  }

  get isAuthenticated(): boolean {
    return this.authenticatedState
  }

  onPathChange(listener: (path: C.DNConnectionPathInfo) => void): C.Dispose {
    this.pathListeners.add(listener)
    return () => {
      this.pathListeners.delete(listener)
    }
  }

  onChannel(handler: C.DNInboundChannelHandler): C.Dispose {
    this.streamHandler = handler
    return () => {
      if (this.streamHandler === handler) this.streamHandler = undefined
    }
  }

  async startOutboundHandshake(signal?: AbortSignal): Promise<void> {
    if (!this.initiator) throw new DNError('FRAME_INVALID', 'Cannot start outbound handshake on inbound connection')
    const unsigned = {
      kind: 'hello' as const,
      version: E2E_PROTOCOL_VERSION,
      sessionId: this.sessionIdHex,
      ephPub: toBase64Url(this.localEph.publicKey),
      nonce: this.localNonce,
      id: this.localIdentity.id,
      publicKey: toBase64Url(this.localIdentity.publicKey),
      derpKey: this.localDerpKeyHex,
      group: this.binding.group,
      usage: this.binding.usage,
    }
    const signature = await this.localKey.sign(Buffer.from(canonicalJson(unsigned), 'utf8'))
    const hello: DerpHelloMessage = { ...unsigned, signature: toBase64Url(signature) }
    const wire = encodeOuterPacket(
      OuterPacketKind.HandshakeHello,
      this.sessionId,
      Buffer.from(JSON.stringify(hello), 'utf8'),
    )
    if (this.closing) return
    this.safeSendRaw(wire)
    this.handshakeResendTimer = setInterval(() => {
      try {
        if (this.closing || this.keys) {
          this.clearHandshakeResend()
          return
        }
        this.safeSendRaw(wire)
      } catch (error) {
        this.failConnection(error)
      }
    }, HANDSHAKE_RESEND_MS)
    this.handshakeResendTimer.unref?.()
    await raceAbort(this.authenticated, signal)
  }

  handleIncomingPacket(srcDerpKeyHex: string, parsed: ParsedOuterPacket): void {
    if (this.closing) return
    if (srcDerpKeyHex !== this.remoteDerpKeyHex) {
      log.debug('packet.src_mismatch id=%s expected=%s got=%s', this.id, this.remoteDerpKeyHex.slice(0, 12), srcDerpKeyHex.slice(0, 12))
      return
    }
    try {
      switch (parsed.kind) {
        case OuterPacketKind.HandshakeHello:
          void this.handleHandshakeHello(parsed.body).catch((error) => this.failConnection(error))
          return
        case OuterPacketKind.HandshakeAck:
          void this.handleHandshakeAck(parsed.body).catch((error) => this.failConnection(error))
          return
        case OuterPacketKind.HandshakeReject:
          this.handleHandshakeReject(parsed.body)
          return
        case OuterPacketKind.Data:
          this.handleEncryptedDataPacket(parsed.body)
          return
        case OuterPacketKind.Ack:
          this.handleEncryptedAckPacket(parsed.body)
          return
        default:
          this.failConnection(new DNError('FRAME_INVALID', `Unknown DERP outer packet kind 0x${parsed.kind.toString(16)}`))
      }
    } catch (error) {
      this.failConnection(error)
    }
  }

  handlePeerGone(reason: DerpPeerGoneReasonCode): void {
    if (this.closing) return
    if (!this.authenticatedState) {
      this.abort(new DNError('CONNECTION_FAILED', `Remote peer is not reachable on DERP relay (reason=${reason})`))
      return
    }
    this.abort(new DNError('CONNECTION_LOST', `Remote peer disconnected from DERP relay (reason=${reason})`))
  }

  async openChannel(protocol: C.ProtocolId, options?: C.DialOptions): Promise<C.DNChannelIO> {
    if (!this.authenticatedState) {
      await raceAbortTimeout(this.authenticated, options?.signal, options?.timeoutMs)
    }
    if (this.closing) {
      throw new DNError('CONNECTION_LOST', 'DERP connection is closed')
    }
    if (options?.signal?.aborted) {
      throw new DNError('CANCELLED', 'DERP channel open was cancelled')
    }
    if (this.binding.usage === 'dedicated') {
      if (!this.initiator || this.dedicatedStreamOpened || this.streams.size > 0) {
        throw new DNError('CHANNEL_BUSY', 'DERP dedicated connection already has a channel')
      }
      this.dedicatedStreamOpened = true
    }

    const streamId = this.nextStreamId
    this.nextStreamId += 2
    const entry: StreamEntry = {
      streamId,
      opened: false,
      localEnded: false,
      remoteEnded: false,
      sendWindow: STREAM_INITIAL_WINDOW,
      windowWaiters: [],
      unackedReadBytes: 0,
      readPaused: false,
    }
    this.streams.set(streamId, entry)

    return new Promise<C.DNChannelIO>((resolve, reject) => {
      const cleanup = () => {
        if (timer) clearTimeout(timer)
        if (onAbort && options?.signal) options.signal.removeEventListener('abort', onAbort)
      }
      let timer: ReturnType<typeof setTimeout> | undefined
      let onAbort: (() => void) | undefined
      if (options?.timeoutMs !== undefined) {
        timer = setTimeout(() => {
          this.failStream(streamId, new DNError('CONNECT_TIMEOUT', 'DERP channel open timed out'), true)
        }, Math.max(1, options.timeoutMs))
      }
      if (options?.signal) {
        onAbort = () => {
          this.failStream(streamId, new DNError('CANCELLED', 'DERP channel open was cancelled'), true)
        }
        options.signal.addEventListener('abort', onAbort, { once: true })
      }
      entry.pending = {
        protocol,
        resolve: (stream) => {
          cleanup()
          resolve(stream)
        },
        reject: (error) => {
          cleanup()
          reject(error)
        },
        signal: options?.signal,
        onAbort,
        timer,
      }

      const protoBytes = Buffer.from(protocol, 'utf8')
      const body = Buffer.allocUnsafe(4 + protoBytes.byteLength)
      body.writeUInt32BE(streamId, 0)
      protoBytes.copy(body, 4)
      this.enqueueReliable(InnerFrameType.StreamOpen, body)
    })
  }

  async close(): Promise<void> {
    if (this.closing) return this.closed.then(() => undefined)
    this.closing = true
    if (this.keys) {
      try {
        this.enqueueReliable(InnerFrameType.ConnClose, EMPTY_BYTES)
        await this.waitTxDrained(400)
      } catch {
        // Best-effort close notification
      }
    }
    this.finish({ kind: 'normal' })
  }

  abort(error?: Error): void {
    if (this.closing) return
    this.closing = true
    const reason = error instanceof DNError
      ? error
      : new DNError('CONNECTION_LOST', error?.message ?? 'DERP connection aborted', error ? { cause: error } : undefined)
    if (this.keys) {
      try {
        this.enqueueReliable(
          InnerFrameType.ConnAbort,
          Buffer.from(JSON.stringify({ code: reason.code, message: reason.message }), 'utf8'),
        )
      } catch {
        // Ignore send errors during abort
      }
    }
    this.finish({
      kind: 'aborted',
      error: { code: reason.code, message: reason.message },
    })
  }

  private async handleHandshakeHello(body: Uint8Array): Promise<void> {
    try {
      if (this.initiator || this.closing) return
      if (this.cachedAckWire) {
        // Duplicate hello retransmission while waiting for confirm
        this.safeSendRaw(this.cachedAckWire)
        return
      }
      if (body.byteLength > MAX_HANDSHAKE_JSON_BYTES) {
        throw new DNError('FRAME_INVALID', 'DERP handshake hello is too large')
      }
      let hello: DerpHelloMessage
      try {
        hello = JSON.parse(Buffer.from(body).toString('utf8')) as DerpHelloMessage
      } catch (error) {
        throw new DNError('FRAME_INVALID', 'Invalid DERP handshake hello JSON', { cause: error })
      }
      if (hello.version !== E2E_PROTOCOL_VERSION) {
        const message = `Incompatible DERP E2E protocol version ${String(hello.version)} (expected v${E2E_PROTOCOL_VERSION})`
        this.sendHandshakeReject('PROTOCOL_UNSUPPORTED', message)
        throw new DNError('PROTOCOL_UNSUPPORTED', message)
      }
      if (
        hello.kind !== 'hello'
        || hello.sessionId !== this.sessionIdHex
        || typeof hello.ephPub !== 'string'
        || typeof hello.nonce !== 'string'
        || hello.nonce.length === 0
        || typeof hello.id !== 'string'
        || typeof hello.publicKey !== 'string'
        || hello.derpKey !== this.remoteDerpKeyHex
        || typeof hello.group !== 'string'
        || hello.group.length === 0
        || (hello.usage !== 'shared' && hello.usage !== 'dedicated')
        || typeof hello.signature !== 'string'
      ) {
        this.sendHandshakeReject('FRAME_INVALID', 'Invalid DERP handshake hello fields')
        throw new DNError('FRAME_INVALID', 'Invalid DERP handshake hello fields')
      }
      const remotePubKey = verifyDeviceIdentity(hello.id, hello.publicKey)
      if (!remotePubKey) {
        this.sendHandshakeReject('IDENTITY_MISMATCH', 'Invalid DERP peer identity')
        throw new DNError('IDENTITY_MISMATCH', 'Invalid DERP peer identity')
      }
      const unsigned = {
        kind: 'hello' as const,
        version: E2E_PROTOCOL_VERSION,
        sessionId: hello.sessionId,
        ephPub: hello.ephPub,
        nonce: hello.nonce,
        id: hello.id,
        publicKey: hello.publicKey,
        derpKey: hello.derpKey,
        group: hello.group,
        usage: hello.usage,
      }
      if (!verifyEd25519Signature(hello.publicKey, canonicalJson(unsigned), hello.signature)) {
        this.sendHandshakeReject('IDENTITY_MISMATCH', 'Invalid DERP hello signature')
        throw new DNError('IDENTITY_MISMATCH', 'Invalid DERP hello signature')
      }

      const peerEphPub = fromBase64Url(hello.ephPub)
      if (peerEphPub.byteLength !== 32) {
        this.sendHandshakeReject('IDENTITY_MISMATCH', 'Invalid DERP ephemeral public key')
        throw new DNError('IDENTITY_MISMATCH', 'Invalid DERP ephemeral public key')
      }

      this.binding = { group: hello.group, usage: hello.usage }
      this.remoteIdentity = { id: hello.id, publicKey: remotePubKey }

      const sharedSecret = computeX25519SharedSecret(this.localEph.secretKey, peerEphPub)
      const transcriptHash = computeE2ETranscriptHash({
        sessionId: this.sessionId,
        initiatorEphPub: peerEphPub,
        responderEphPub: this.localEph.publicKey,
        initiatorNonce: hello.nonce,
        responderNonce: this.localNonce,
        initiatorId: hello.id,
        responderId: this.localIdentity.id,
        initiatorDerpKeyHex: this.remoteDerpKeyHex,
        responderDerpKeyHex: this.localDerpKeyHex,
        binding: this.binding,
      })
      this.transcriptHash = transcriptHash
      this.keys = deriveE2ESessionKeys(sharedSecret, transcriptHash)
      this.startRetransmitLoop()

      const unsignedAck = {
        kind: 'ack' as const,
        version: E2E_PROTOCOL_VERSION,
        sessionId: this.sessionIdHex,
        ephPub: toBase64Url(this.localEph.publicKey),
        nonce: this.localNonce,
        remoteNonce: hello.nonce,
        id: this.localIdentity.id,
        publicKey: toBase64Url(this.localIdentity.publicKey),
        derpKey: this.localDerpKeyHex,
        transcript: toBase64Url(transcriptHash),
      }
      const signature = await this.localKey.sign(Buffer.from(canonicalJson(unsignedAck), 'utf8'))
      if (this.closing) return
      const ack: DerpAckMessage = { ...unsignedAck, signature: toBase64Url(signature) }
      this.cachedAckWire = encodeOuterPacket(
        OuterPacketKind.HandshakeAck,
        this.sessionId,
        Buffer.from(JSON.stringify(ack), 'utf8'),
      )
      this.safeSendRaw(this.cachedAckWire)
    } catch (error) {
      this.failConnection(error)
    }
  }

  private async handleHandshakeAck(body: Uint8Array): Promise<void> {
    try {
      if (!this.initiator || this.keys || this.closing) return
      if (body.byteLength > MAX_HANDSHAKE_JSON_BYTES) {
        throw new DNError('FRAME_INVALID', 'DERP handshake ack is too large')
      }
      let ack: DerpAckMessage
      try {
        ack = JSON.parse(Buffer.from(body).toString('utf8')) as DerpAckMessage
      } catch (error) {
        throw new DNError('FRAME_INVALID', 'Invalid DERP handshake ack JSON', { cause: error })
      }
      if (ack.version !== E2E_PROTOCOL_VERSION) {
        throw new DNError(
          'PROTOCOL_UNSUPPORTED',
          `Incompatible DERP E2E protocol version ${String(ack.version)} (expected v${E2E_PROTOCOL_VERSION})`,
        )
      }
      if (
        ack.kind !== 'ack'
        || ack.sessionId !== this.sessionIdHex
        || ack.remoteNonce !== this.localNonce
        || typeof ack.ephPub !== 'string'
        || typeof ack.nonce !== 'string'
        || ack.nonce.length === 0
        || typeof ack.id !== 'string'
        || typeof ack.publicKey !== 'string'
        || ack.derpKey !== this.remoteDerpKeyHex
        || typeof ack.transcript !== 'string'
        || typeof ack.signature !== 'string'
      ) {
        throw new DNError('IDENTITY_MISMATCH', 'Invalid DERP handshake ack fields')
      }
      if (this.expectedPeerId && ack.id !== this.expectedPeerId) {
        throw new DNError('IDENTITY_MISMATCH', 'DERP peer identity does not match expected device')
      }
      const remotePubKey = verifyDeviceIdentity(ack.id, ack.publicKey)
      if (!remotePubKey) {
        throw new DNError('IDENTITY_MISMATCH', 'Invalid DERP responder identity')
      }
      const peerEphPub = fromBase64Url(ack.ephPub)
      if (peerEphPub.byteLength !== 32) {
        throw new DNError('IDENTITY_MISMATCH', 'Invalid DERP responder ephemeral key')
      }
      const transcriptHash = computeE2ETranscriptHash({
        sessionId: this.sessionId,
        initiatorEphPub: this.localEph.publicKey,
        responderEphPub: peerEphPub,
        initiatorNonce: this.localNonce,
        responderNonce: ack.nonce,
        initiatorId: this.localIdentity.id,
        responderId: ack.id,
        initiatorDerpKeyHex: this.localDerpKeyHex,
        responderDerpKeyHex: this.remoteDerpKeyHex,
        binding: this.binding,
      })
      if (toBase64Url(transcriptHash) !== ack.transcript) {
        throw new DNError('IDENTITY_MISMATCH', 'DERP handshake transcript mismatch')
      }
      const unsignedAck = {
        kind: 'ack' as const,
        version: E2E_PROTOCOL_VERSION,
        sessionId: ack.sessionId,
        ephPub: ack.ephPub,
        nonce: ack.nonce,
        remoteNonce: ack.remoteNonce,
        id: ack.id,
        publicKey: ack.publicKey,
        derpKey: ack.derpKey,
        transcript: ack.transcript,
      }
      if (!verifyEd25519Signature(ack.publicKey, canonicalJson(unsignedAck), ack.signature)) {
        throw new DNError('IDENTITY_MISMATCH', 'Invalid DERP handshake ack signature')
      }

      const sharedSecret = computeX25519SharedSecret(this.localEph.secretKey, peerEphPub)
      this.remoteIdentity = { id: ack.id, publicKey: remotePubKey }
      this.transcriptHash = transcriptHash
      this.keys = deriveE2ESessionKeys(sharedSecret, transcriptHash)
      this.clearHandshakeResend()
      this.startRetransmitLoop()

      const confirmSig = await this.localKey.sign(transcriptHash)
      if (this.closing) return
      this.enqueueReliable(
        InnerFrameType.Confirm,
        Buffer.from(JSON.stringify({ signature: toBase64Url(confirmSig) }), 'utf8'),
      )
    } catch (error) {
      this.failConnection(error)
    }
  }

  private handleHandshakeReject(body: Uint8Array): void {
    if (this.authenticatedState) return
    try {
      const parsed = JSON.parse(Buffer.from(body).toString('utf8')) as DerpHandshakeRejectMessage
      if (parsed.kind === 'reject' && typeof parsed.code === 'string' && typeof parsed.message === 'string') {
        this.abort(new DNError(parsed.code, parsed.message))
        return
      }
    } catch {
      // Fall through to generic rejection
    }
    this.abort(new DNError('CONNECTION_FAILED', 'DERP handshake rejected'))
  }

  private sendHandshakeReject(code: C.DNErrorCode, message: string): void {
    try {
      const payload: DerpHandshakeRejectMessage = { kind: 'reject', code, message }
      this.safeSendRaw(
        encodeOuterPacket(
          OuterPacketKind.HandshakeReject,
          this.sessionId,
          Buffer.from(JSON.stringify(payload), 'utf8'),
        ),
      )
    } catch {
      // Best-effort
    }
  }

  private handleEncryptedDataPacket(body: Uint8Array): void {
    const keys = this.keys
    if (!keys) return
    if (body.byteLength < 4 + 16) {
      throw new DNError('FRAME_INVALID', 'DERP encrypted data packet is truncated')
    }
    const view = Buffer.from(body.buffer, body.byteOffset, body.byteLength)
    const seq = view.readUInt32BE(0)
    if (seq === 0) {
      throw new DNError('FRAME_INVALID', 'DERP packet sequence number must be positive')
    }
    const ciphertext = body.subarray(4)
    const rxKey = this.initiator ? keys.responderToInitiator : keys.initiatorToResponder
    const rxDir: 0 | 1 = this.initiator ? 1 : 0

    // Always authenticate ciphertext before accepting or discarding duplicates!
    const plaintext = this.e2eCrypto.open(rxKey, seq, this.sessionId, rxDir, ciphertext)
    if (plaintext.byteLength < 5) {
      throw new DNError('FRAME_INVALID', 'DERP inner reliable frame is truncated')
    }
    const pView = Buffer.from(plaintext.buffer, plaintext.byteOffset, plaintext.byteLength)
    const piggybackAck = pView.readUInt32BE(0)
    const innerType = pView[4]!
    const innerBody = Uint8Array.from(plaintext.subarray(5))

    this.processAck(piggybackAck, 0)

    if (seq < this.expectedRxSeq) {
      // Duplicate packet: send ACK immediately so peer clears in-flight entry
      this.sendStandaloneAck()
      return
    }
    if (seq > this.expectedRxSeq + MAX_OUT_OF_ORDER_BUFFER) {
      // Outside receive reorder window; let peer retransmit once window advances
      this.sendStandaloneAck()
      return
    }

    if (seq === this.expectedRxSeq) {
      this.expectedRxSeq += 1
      this.dispatchInnerFrame(innerType, innerBody)
      while (this.rxReorder.has(this.expectedRxSeq) && !this.closing) {
        const next = this.rxReorder.get(this.expectedRxSeq)!
        this.rxReorder.delete(this.expectedRxSeq)
        this.expectedRxSeq += 1
        this.processAck(next.piggybackAck, 0)
        this.dispatchInnerFrame(next.innerType, next.body)
      }
      this.packetsSinceAck += 1
      if (this.packetsSinceAck >= ACK_EVERY_N_PACKETS) {
        this.sendStandaloneAck()
      } else {
        this.scheduleDelayedAck()
      }
    } else {
      if (!this.rxReorder.has(seq)) {
        this.rxReorder.set(seq, { piggybackAck, innerType, body: innerBody })
      }
      // Out-of-order arrival: immediately send SACK to trigger fast retransmit
      this.sendStandaloneAck()
    }
  }

  private handleEncryptedAckPacket(body: Uint8Array): void {
    const keys = this.keys
    if (!keys) return
    if (body.byteLength < 4 + 16) {
      throw new DNError('FRAME_INVALID', 'DERP encrypted ack packet is truncated')
    }
    const view = Buffer.from(body.buffer, body.byteOffset, body.byteLength)
    const ackSeq = view.readUInt32BE(0)
    const ciphertext = body.subarray(4)
    const rxKey = this.initiator ? keys.responderToInitiator : keys.initiatorToResponder
    const rxAckDir: 2 | 3 = this.initiator ? 3 : 2
    const plaintext = this.e2eCrypto.open(rxKey, ackSeq, this.sessionId, rxAckDir, ciphertext)
    if (plaintext.byteLength < 8) {
      throw new DNError('FRAME_INVALID', 'DERP ack payload is truncated')
    }
    const pView = Buffer.from(plaintext.buffer, plaintext.byteOffset, plaintext.byteLength)
    const cumulativeAck = pView.readUInt32BE(0)
    const sackBitmap = pView.readUInt32BE(4)
    this.processAck(cumulativeAck, sackBitmap)
  }

  private processAck(cumulativeAck: number, sackBitmap: number): void {
    const now = Date.now()
    let ackedAny = false

    for (const [seq, entry] of this.inFlight) {
      if (seq <= cumulativeAck) {
        if (entry.attempts === 0) {
          this.updateRtt(Math.max(0, now - entry.sentAt))
        }
        this.inFlight.delete(seq)
        ackedAny = true
      } else if (sackBitmap !== 0) {
        const delta = seq - cumulativeAck
        if (delta >= 1 && delta <= 32 && ((sackBitmap >>> (delta - 1)) & 1) === 1) {
          if (entry.attempts === 0) {
            this.updateRtt(Math.max(0, now - entry.sentAt))
          }
          this.inFlight.delete(seq)
          ackedAny = true
        }
      }
    }

    // Fast retransmit for the missing gap packet when SACK indicates packets beyond it arrived
    if (sackBitmap !== 0) {
      const missingSeq = cumulativeAck + 1
      const missing = this.inFlight.get(missingSeq)
      if (missing) {
        missing.dupAcks += 1
        if (missing.dupAcks === 2) {
          missing.attempts += 1
          missing.nextRetryAt = now + missing.rtoMs
          this.safeSendRaw(missing.wire)
        }
      }
    }

    if (ackedAny) {
      this.flushTxQueue()
      if (this.inFlight.size === 0 && this.txQueue.length === 0) {
        for (const resolve of this.txDrainWaiters.splice(0)) resolve()
      }
    }
  }

  private dispatchInnerFrame(innerType: number, body: Uint8Array): void {
    if (this.closing) return
    switch (innerType) {
      case InnerFrameType.Confirm:
        void this.handleConfirmFrame(body).catch((error) => this.failConnection(error))
        return
      case InnerFrameType.Accepted:
        if (!this.initiator || this.authenticatedState) {
          throw new DNError('FRAME_INVALID', 'Unexpected DERP accepted frame')
        }
        this.authenticatedState = true
        this.startHeartbeat()
        log.info('handshake.accepted id=%s peer=%s relay=%s', this.id, this.remoteIdentity.id, this.relayUrl)
        this.resolveAuthenticated()
        return
      case InnerFrameType.Rejected: {
        let code: C.DNErrorCode = 'TRUST_DENIED'
        let message = 'DERP connection rejected'
        try {
          const parsed = JSON.parse(Buffer.from(body).toString('utf8')) as { code?: C.DNErrorCode; message?: string }
          if (parsed.code) code = parsed.code
          if (parsed.message) message = parsed.message
        } catch {
          // Use defaults
        }
        this.abort(new DNError(code, message))
        return
      }
      case InnerFrameType.StreamOpen:
        this.handleStreamOpen(body)
        return
      case InnerFrameType.StreamOpenOk:
        this.handleStreamOpenOk(body)
        return
      case InnerFrameType.StreamOpenReject:
        this.handleStreamOpenReject(body)
        return
      case InnerFrameType.StreamData:
        this.handleStreamData(body)
        return
      case InnerFrameType.StreamWindow:
        this.handleStreamWindow(body)
        return
      case InnerFrameType.StreamFin:
        this.handleStreamFin(body)
        return
      case InnerFrameType.StreamRst:
        this.handleStreamRst(body)
        return
      case InnerFrameType.ConnPing:
        if (body.byteLength === 8) {
          this.enqueueReliable(InnerFrameType.ConnPong, body)
        }
        return
      case InnerFrameType.ConnPong:
        if (body.byteLength === 8 && this.pendingPing && toHex(body) === this.pendingPing.tokenHex) {
          clearTimeout(this.pendingPing.timer)
          const rtt = Math.max(0, Date.now() - this.pendingPing.sentAt)
          this.pendingPing = undefined
          this.updateRtt(rtt)
        }
        return
      case InnerFrameType.ConnClose:
        this.closing = true
        this.sendStandaloneAck()
        this.finish({ kind: 'normal' })
        return
      case InnerFrameType.ConnAbort: {
        let code: C.DNErrorCode = 'CONNECTION_LOST'
        let message = 'Remote DERP connection aborted'
        try {
          const parsed = JSON.parse(Buffer.from(body).toString('utf8')) as { code?: C.DNErrorCode; message?: string }
          if (parsed.code) code = parsed.code
          if (parsed.message) message = parsed.message
        } catch {
          // Use defaults
        }
        this.closing = true
        this.finish({ kind: 'aborted', error: { code, message } })
        return
      }
      default:
        throw new DNError('FRAME_INVALID', `Unknown DERP inner frame type 0x${innerType.toString(16)}`)
    }
  }

  private async handleConfirmFrame(body: Uint8Array): Promise<void> {
    try {
      if (this.initiator || this.confirmReceived || !this.transcriptHash || !this.remoteIdentity) {
        throw new DNError('FRAME_INVALID', 'Unexpected DERP confirm frame')
      }
      this.confirmReceived = true
      let signature = ''
      try {
        const parsed = JSON.parse(Buffer.from(body).toString('utf8')) as { signature?: unknown }
        if (typeof parsed.signature !== 'string') throw new Error('missing signature')
        signature = parsed.signature
      } catch (error) {
        throw new DNError('IDENTITY_MISMATCH', 'Invalid DERP confirm payload', { cause: error })
      }
      if (!verifyEd25519Signature(toBase64Url(this.remoteIdentity.publicKey), this.transcriptHash, signature)) {
        throw new DNError('IDENTITY_MISMATCH', 'Invalid DERP confirm signature')
      }
      if (!this.acceptInboundFn) {
        throw new DNError('PROVIDER_UNAVAILABLE', 'DERP provider cannot admit inbound connection')
      }
      try {
        await this.acceptInboundFn(this)
        if (this.closing) return
        this.authenticatedState = true
        this.startHeartbeat()
        log.info('handshake.accepted.inbound id=%s peer=%s relay=%s', this.id, this.remoteIdentity.id, this.relayUrl)
        this.resolveAuthenticated()
        this.enqueueReliable(InnerFrameType.Accepted, EMPTY_BYTES)
      } catch (error) {
        const failure = error instanceof DNError ? error : new DNError('TRUST_DENIED', 'DERP connection rejected', { cause: error })
        try {
          this.enqueueReliable(
            InnerFrameType.Rejected,
            Buffer.from(JSON.stringify({ code: failure.code, message: failure.message }), 'utf8'),
          )
          await this.waitTxDrained(250)
        } catch {
          // Best-effort rejection delivery
        }
        this.abort(failure)
      }
    } catch (error) {
      this.failConnection(error)
    }
  }

  private handleStreamOpen(body: Uint8Array): void {
    if (!this.authenticatedState || body.byteLength < 5) {
      throw new DNError('FRAME_INVALID', 'Invalid DERP stream open frame')
    }
    const view = Buffer.from(body.buffer, body.byteOffset, body.byteLength)
    const streamId = view.readUInt32BE(0)
    const protocol = view.subarray(4).toString('utf8')
    const handler = this.streamHandler
    if (!handler || this.streams.has(streamId)) {
      this.sendStreamOpenReject(streamId, 'CHANNEL_BUSY', 'DERP stream is unavailable')
      return
    }
    if (this.binding.usage === 'dedicated' && (this.dedicatedStreamOpened || this.streams.size > 0)) {
      this.sendStreamOpenReject(streamId, 'CHANNEL_BUSY', 'DERP dedicated connection already has a channel')
      return
    }
    if (this.binding.usage === 'dedicated') {
      this.dedicatedStreamOpened = true
    }

    const entry: StreamEntry = {
      streamId,
      opened: false,
      localEnded: false,
      remoteEnded: false,
      sendWindow: STREAM_INITIAL_WINDOW,
      windowWaiters: [],
      unackedReadBytes: 0,
      readPaused: false,
    }
    this.streams.set(streamId, entry)

    let handled = false
    const request: C.DNInboundChannel = {
      protocol,
      signal: this.inboundController.signal,
      accept: async () => {
        if (handled) throw new DNError('CHANNEL_BUSY', 'Inbound DERP stream was already handled')
        handled = true
        if (this.closing || !this.streams.has(streamId)) {
          throw new DNError('CONNECTION_LOST', 'DERP connection closed before stream acceptance')
        }
        entry.opened = true
        entry.stream = this.createStreamIO(entry)
        const okBody = Buffer.allocUnsafe(4)
        okBody.writeUInt32BE(streamId, 0)
        this.enqueueReliable(InnerFrameType.StreamOpenOk, okBody)
        return entry.stream
      },
      reject: async (error) => {
        if (handled) return
        handled = true
        this.streams.delete(streamId)
        this.sendStreamOpenReject(streamId, error.code, error.message)
      },
    }
    void Promise.resolve(handler(request)).catch((error) => {
      if (!handled) {
        handled = true
        this.streams.delete(streamId)
        const failure = error instanceof DNError ? error : new DNError('CHANNEL_REJECTED', 'Inbound DERP stream handler failed', { cause: error })
        this.sendStreamOpenReject(streamId, failure.code, failure.message)
      }
      log.error('channel.handler.failed id=%s streamId=%d code=%s', this.id, streamId, errorCode(error))
    })
  }

  private handleStreamOpenOk(body: Uint8Array): void {
    if (body.byteLength < 4) throw new DNError('FRAME_INVALID', 'Invalid DERP stream open-ok frame')
    const streamId = Buffer.from(body.buffer, body.byteOffset, body.byteLength).readUInt32BE(0)
    const entry = this.streams.get(streamId)
    if (!entry?.pending) return
    const pending = entry.pending
    entry.pending = undefined
    entry.opened = true
    entry.stream = this.createStreamIO(entry)
    pending.resolve(entry.stream)
  }

  private handleStreamOpenReject(body: Uint8Array): void {
    if (body.byteLength < 4) throw new DNError('FRAME_INVALID', 'Invalid DERP stream open-reject frame')
    const view = Buffer.from(body.buffer, body.byteOffset, body.byteLength)
    const streamId = view.readUInt32BE(0)
    let code: C.DNErrorCode = 'CHANNEL_REJECTED'
    let message = 'DERP stream rejected'
    if (view.byteLength > 4) {
      try {
        const parsed = JSON.parse(view.subarray(4).toString('utf8')) as { code?: C.DNErrorCode; message?: string }
        if (parsed.code) code = parsed.code
        if (parsed.message) message = parsed.message
      } catch {
        // Use defaults
      }
    }
    this.failStream(streamId, new DNError(code, message), false)
  }

  private handleStreamData(body: Uint8Array): void {
    if (body.byteLength < 4) throw new DNError('FRAME_INVALID', 'Invalid DERP stream data frame')
    const view = Buffer.from(body.buffer, body.byteOffset, body.byteLength)
    const streamId = view.readUInt32BE(0)
    const chunk = body.subarray(4)
    const entry = this.streams.get(streamId)
    if (!entry?.stream || entry.remoteEnded) return
    if (chunk.byteLength === 0) return
    entry.stream.pushInboundData(chunk)
  }

  private handleStreamWindow(body: Uint8Array): void {
    if (body.byteLength < 8) throw new DNError('FRAME_INVALID', 'Invalid DERP stream window frame')
    const view = Buffer.from(body.buffer, body.byteOffset, body.byteLength)
    const streamId = view.readUInt32BE(0)
    const increment = view.readUInt32BE(4)
    const entry = this.streams.get(streamId)
    if (!entry || increment === 0) return
    entry.sendWindow += increment
    const waiters = entry.windowWaiters.splice(0)
    for (const waiter of waiters) waiter.resolve()
  }

  private handleStreamFin(body: Uint8Array): void {
    if (body.byteLength < 4) throw new DNError('FRAME_INVALID', 'Invalid DERP stream fin frame')
    const streamId = Buffer.from(body.buffer, body.byteOffset, body.byteLength).readUInt32BE(0)
    const entry = this.streams.get(streamId)
    if (!entry || entry.remoteEnded) return
    entry.remoteEnded = true
    entry.stream?.endReadable()
    if (entry.localEnded) {
      this.streams.delete(streamId)
    }
  }

  private handleStreamRst(body: Uint8Array): void {
    if (body.byteLength < 4) throw new DNError('FRAME_INVALID', 'Invalid DERP stream reset frame')
    const view = Buffer.from(body.buffer, body.byteOffset, body.byteLength)
    const streamId = view.readUInt32BE(0)
    let code: C.DNErrorCode = 'CHANNEL_CLOSED'
    let message = 'Remote DERP stream reset'
    if (view.byteLength > 4) {
      try {
        const parsed = JSON.parse(view.subarray(4).toString('utf8')) as { code?: C.DNErrorCode; message?: string }
        if (parsed.code) code = parsed.code
        if (parsed.message) message = parsed.message
      } catch {
        // Use defaults
      }
    }
    this.failStream(streamId, new DNError(code, message), false)
  }

  private createStreamIO(entry: StreamEntry): DNDerpChannelIO {
    return new DNDerpChannelIO({
      maxReadBufferBytes: STREAM_MAX_READ_BUFFER,
      writeData: (chunk) => this.writeStreamData(entry, chunk),
      endWrite: () => this.endStreamWrite(entry),
      abortStream: (error) => this.failStream(entry.streamId, error, true),
      onReadConsumed: (bytes) => this.replenishStreamWindow(entry, bytes),
    })
  }

  private async writeStreamData(entry: StreamEntry, data: Uint8Array): Promise<void> {
    let offset = 0
    while (offset < data.byteLength) {
      if (this.closing || !this.streams.has(entry.streamId) || entry.localEnded) {
        throw new DNError('CHANNEL_CLOSED', 'DERP stream write side is closed')
      }
      while (entry.sendWindow <= 0) {
        await new Promise<void>((resolve, reject) => {
          entry.windowWaiters.push({ resolve, reject })
        })
        if (this.closing || !this.streams.has(entry.streamId) || entry.localEnded) {
          throw new DNError('CHANNEL_CLOSED', 'DERP stream write side is closed')
        }
      }
      while (this.txQueue.length >= MAX_TX_QUEUE_FRAMES && !this.closing) {
        await new Promise<void>((resolve) => {
          this.txSpaceWaiters.push(resolve)
        })
      }
      if (this.closing || !this.streams.has(entry.streamId) || entry.localEnded) {
        throw new DNError('CHANNEL_CLOSED', 'DERP stream write side is closed')
      }
      const chunkLen = Math.min(MAX_STREAM_CHUNK_BYTES, entry.sendWindow, data.byteLength - offset)
      entry.sendWindow -= chunkLen
      const body = Buffer.allocUnsafe(4 + chunkLen)
      body.writeUInt32BE(entry.streamId, 0)
      body.set(data.subarray(offset, offset + chunkLen), 4)
      this.enqueueReliable(InnerFrameType.StreamData, body)
      offset += chunkLen
    }
  }

  private async endStreamWrite(entry: StreamEntry): Promise<void> {
    if (entry.localEnded) return
    entry.localEnded = true
    if (!this.closing && this.streams.has(entry.streamId)) {
      const body = Buffer.allocUnsafe(4)
      body.writeUInt32BE(entry.streamId, 0)
      this.enqueueReliable(InnerFrameType.StreamFin, body)
    }
    if (entry.remoteEnded) {
      this.streams.delete(entry.streamId)
    }
  }

  private replenishStreamWindow(entry: StreamEntry, consumedBytes: number): void {
    if (this.closing || entry.remoteEnded || !this.streams.has(entry.streamId)) return
    entry.unackedReadBytes += consumedBytes
    if (entry.unackedReadBytes >= STREAM_WINDOW_UPDATE_THRESHOLD) {
      const increment = entry.unackedReadBytes
      entry.unackedReadBytes = 0
      const body = Buffer.allocUnsafe(8)
      body.writeUInt32BE(entry.streamId, 0)
      body.writeUInt32BE(increment, 4)
      this.enqueueReliable(InnerFrameType.StreamWindow, body)
    }
  }

  private sendStreamOpenReject(streamId: number, code: C.DNErrorCode, message: string): void {
    if (this.closing || !this.keys) return
    const payload = Buffer.from(JSON.stringify({ code, message }), 'utf8')
    const body = Buffer.allocUnsafe(4 + payload.byteLength)
    body.writeUInt32BE(streamId, 0)
    payload.copy(body, 4)
    this.enqueueReliable(InnerFrameType.StreamOpenReject, body)
  }

  private failStream(streamId: number, error: Error, notifyRemote: boolean): void {
    const entry = this.streams.get(streamId)
    if (!entry) return
    this.streams.delete(streamId)
    const failure = error instanceof DNError ? error : new DNError('CHANNEL_CLOSED', error.message, { cause: error })
    if (entry.pending) {
      const pending = entry.pending
      entry.pending = undefined
      pending.reject(failure)
    }
    for (const waiter of entry.windowWaiters.splice(0)) {
      waiter.reject(failure)
    }
    if (notifyRemote && !this.closing && this.keys && !(entry.localEnded && entry.remoteEnded)) {
      const payload = Buffer.from(JSON.stringify({ code: failure.code, message: failure.message }), 'utf8')
      const body = Buffer.allocUnsafe(4 + payload.byteLength)
      body.writeUInt32BE(streamId, 0)
      payload.copy(body, 4)
      this.enqueueReliable(InnerFrameType.StreamRst, body)
    }
    if (entry.stream && !entry.stream.destroyed) {
      entry.stream.destroyFromSession(failure)
    }
  }

  private enqueueReliable(innerType: number, body: Uint8Array): void {
    if (!this.keys || this.closedSettled) return
    this.txQueue.push({ innerType, body })
    this.flushTxQueue()
  }

  private flushTxQueue(): void {
    const keys = this.keys
    if (!keys || this.closedSettled) return
    const txKey = this.initiator ? keys.initiatorToResponder : keys.responderToInitiator
    const txDir: 0 | 1 = this.initiator ? 0 : 1

    try {
      while (this.txQueue.length > 0 && this.inFlight.size < MAX_IN_FLIGHT_PACKETS) {
        const item = this.txQueue.shift()!
        const seq = ++this.nextTxSeq
        const piggybackAck = this.expectedRxSeq - 1
        const plaintext = Buffer.allocUnsafe(5 + item.body.byteLength)
        plaintext.writeUInt32BE(piggybackAck, 0)
        plaintext[4] = item.innerType & 0xff
        if (item.body.byteLength > 0) {
          plaintext.set(item.body, 5)
        }
        const sealed = this.e2eCrypto.seal(txKey, seq, this.sessionId, txDir, plaintext)
        const dataBody = Buffer.allocUnsafe(4 + sealed.byteLength)
        dataBody.writeUInt32BE(seq, 0)
        dataBody.set(sealed, 4)
        const wire = encodeOuterPacket(OuterPacketKind.Data, this.sessionId, dataBody)
        const now = Date.now()
        this.inFlight.set(seq, {
          seq,
          wire,
          sentAt: now,
          nextRetryAt: now + RETRANSMIT_INITIAL_RTO_MS,
          rtoMs: RETRANSMIT_INITIAL_RTO_MS,
          attempts: 0,
          dupAcks: 0,
        })
        this.packetsSinceAck = 0
        this.clearAckDelayTimer()
        this.safeSendRaw(wire)
      }

      if (this.txQueue.length < MAX_TX_QUEUE_FRAMES && this.txSpaceWaiters.length > 0) {
        for (const resolve of this.txSpaceWaiters.splice(0)) resolve()
      }
    } catch (error) {
      this.txQueue.length = 0
      if (!this.closing) {
        this.failConnection(error)
      } else {
        log.debug('tx.flush.failed_while_closing id=%s code=%s', this.id, errorCode(error))
      }
    }
  }

  private sendStandaloneAck(): void {
    const keys = this.keys
    if (!keys || this.closedSettled) return
    try {
      this.packetsSinceAck = 0
      this.clearAckDelayTimer()

      const cumulativeAck = this.expectedRxSeq - 1
      let sackBitmap = 0
      for (const bufferedSeq of this.rxReorder.keys()) {
        const delta = bufferedSeq - cumulativeAck
        if (delta >= 1 && delta <= 32) {
          sackBitmap |= (1 << (delta - 1)) >>> 0
        }
      }

      const ackSeq = ++this.nextAckSeq
      const plaintext = Buffer.allocUnsafe(8)
      plaintext.writeUInt32BE(cumulativeAck, 0)
      plaintext.writeUInt32BE(sackBitmap >>> 0, 4)
      const txKey = this.initiator ? keys.initiatorToResponder : keys.responderToInitiator
      const txAckDir: 2 | 3 = this.initiator ? 2 : 3
      const sealed = this.e2eCrypto.seal(txKey, ackSeq, this.sessionId, txAckDir, plaintext)
      const ackBody = Buffer.allocUnsafe(4 + sealed.byteLength)
      ackBody.writeUInt32BE(ackSeq, 0)
      ackBody.set(sealed, 4)
      const wire = encodeOuterPacket(OuterPacketKind.Ack, this.sessionId, ackBody)
      this.safeSendRaw(wire)
    } catch (error) {
      if (!this.closing) {
        this.failConnection(error)
      } else {
        log.debug('ack.send.failed_while_closing id=%s code=%s', this.id, errorCode(error))
      }
    }
  }

  private scheduleDelayedAck(): void {
    if (this.ackDelayTimer || this.closedSettled) return
    this.ackDelayTimer = setTimeout(() => {
      this.ackDelayTimer = undefined
      try {
        if (this.packetsSinceAck > 0) {
          this.sendStandaloneAck()
        }
      } catch (error) {
        this.failConnection(error)
      }
    }, ACK_DELAY_MS)
    this.ackDelayTimer.unref?.()
  }

  private startRetransmitLoop(): void {
    if (this.retransmitTimer) return
    this.retransmitTimer = setInterval(() => {
      try {
        if (this.closedSettled || this.inFlight.size === 0) return
        const now = Date.now()
        for (const entry of this.inFlight.values()) {
          if (entry.nextRetryAt > now) continue
          if (entry.attempts >= RETRANSMIT_MAX_ATTEMPTS) {
            this.abort(new DNError('CONNECTION_LOST', 'DERP packet delivery timed out after retries'))
            return
          }
          entry.attempts += 1
          entry.rtoMs = Math.min(RETRANSMIT_MAX_RTO_MS, Math.round(entry.rtoMs * 1.6))
          entry.nextRetryAt = now + entry.rtoMs
          this.safeSendRaw(entry.wire)
        }
      } catch (error) {
        this.failConnection(error)
      }
    }, RETRANSMIT_TICK_MS)
    this.retransmitTimer.unref?.()
  }

  private startHeartbeat(): void {
    if (this.heartbeatTimer || this.heartbeatIntervalMs <= 0) return
    this.heartbeatTimer = setInterval(() => {
      try {
        if (this.closing || !this.authenticatedState || this.pendingPing) return
        const token = randomBytes(8)
        const tokenHex = toHex(token)
        const timer = setTimeout(() => {
          try {
            this.pendingPing = undefined
            this.abort(new DNError('CONNECTION_LOST', 'DERP peer heartbeat timed out'))
          } catch (error) {
            this.failConnection(error)
          }
        }, Math.max(500, this.heartbeatTimeoutMs))
        timer.unref?.()
        this.pendingPing = { tokenHex, sentAt: Date.now(), timer }
        this.enqueueReliable(InnerFrameType.ConnPing, token)
      } catch (error) {
        this.failConnection(error)
      }
    }, this.heartbeatIntervalMs)
    this.heartbeatTimer.unref?.()
  }

  private failConnection(error: unknown, defaultCode: C.DNErrorCode = 'CONNECTION_FAILED'): void {
    const failure = error instanceof DNError
      ? error
      : new DNError(defaultCode, error instanceof Error ? error.message : String(error), { cause: error })
    log.error('session.fault id=%s code=%s message=%s', this.id, failure.code, failure.message)
    if (!this.closing) {
      this.abort(failure)
    } else if (!this.closedSettled) {
      this.finish({
        kind: 'aborted',
        error: { code: failure.code, message: failure.message },
      })
    }
  }

  private updateRtt(rttMs: number): void {
    const rounded = Math.max(0, Math.round(rttMs))
    const prev = this.currentPath.rttMs
    this.currentPath = {
      ...this.currentPath,
      rttMs: rounded,
    }
    if (prev === undefined && this.authenticatedState && !this.closing) {
      for (const listener of [...this.pathListeners]) {
        try {
          listener({ ...this.currentPath })
        } catch {
          // Observer errors are isolated
        }
      }
    }
  }

  private waitTxDrained(timeoutMs: number): Promise<void> {
    if (this.inFlight.size === 0 && this.txQueue.length === 0) return Promise.resolve()
    return new Promise<void>((resolve) => {
      const done = () => {
        clearTimeout(timer)
        resolve()
      }
      const timer = setTimeout(done, timeoutMs)
      this.txDrainWaiters.push(done)
    })
  }

  private safeSendRaw(packet: Uint8Array): void {
    try {
      this.sendPacketFn(packet)
    } catch (error) {
      log.debug('packet.send.failed id=%s code=%s', this.id, errorCode(error))
    }
  }

  private clearHandshakeResend(): void {
    if (this.handshakeResendTimer) {
      clearInterval(this.handshakeResendTimer)
      this.handshakeResendTimer = undefined
    }
  }

  private clearAckDelayTimer(): void {
    if (this.ackDelayTimer) {
      clearTimeout(this.ackDelayTimer)
      this.ackDelayTimer = undefined
    }
  }

  private finish(reason: C.CloseInfo): void {
    if (this.closedSettled) return
    this.closedSettled = true
    this.closing = true
    this.clearHandshakeResend()
    this.clearAckDelayTimer()
    if (this.retransmitTimer) {
      clearInterval(this.retransmitTimer)
      this.retransmitTimer = undefined
    }
    if (this.heartbeatTimer) {
      clearInterval(this.heartbeatTimer)
      this.heartbeatTimer = undefined
    }
    if (this.pendingPing) {
      clearTimeout(this.pendingPing.timer)
      this.pendingPing = undefined
    }
    this.inboundController.abort()

    const failure = new DNError(
      reason.kind === 'aborted' ? reason.error.code : 'CONNECTION_LOST',
      reason.kind === 'aborted' ? reason.error.message : 'DERP connection closed',
    )
    if (!this.authenticatedState) {
      this.rejectAuthenticated(failure)
    }
    for (const resolve of this.txSpaceWaiters.splice(0)) resolve()
    for (const resolve of this.txDrainWaiters.splice(0)) resolve()
    for (const entry of [...this.streams.values()]) {
      if (entry.pending) {
        const pending = entry.pending
        entry.pending = undefined
        pending.reject(failure)
      }
      for (const waiter of entry.windowWaiters.splice(0)) {
        waiter.reject(failure)
      }
      if (entry.stream && !entry.stream.destroyed) {
        entry.stream.destroyFromSession(failure)
      }
    }
    this.streams.clear()
    this.inFlight.clear()
    this.rxReorder.clear()
    this.txQueue.length = 0
    this.pathListeners.clear()
    try {
      this.onDisposeFn(this.sessionIdHex)
    } catch (error) {
      log.debug('session.dispose.failed id=%s code=%s', this.id, errorCode(error))
    }
    this.resolveClosed(reason)
  }
}

interface DNDerpChannelIOOptions {
  readonly maxReadBufferBytes: number
  readonly writeData: (chunk: Uint8Array) => Promise<void>
  readonly endWrite: () => Promise<void>
  readonly abortStream: (error: Error) => void
  readonly onReadConsumed: (bytes: number) => void
}

class DNDerpChannelIO extends Duplex {
  private readonly options: DNDerpChannelIOOptions
  private pendingCreditBytes = 0
  private sessionDestroyed = false

  constructor(options: DNDerpChannelIOOptions) {
    super({ highWaterMark: 64 * 1024 })
    this.options = options
  }

  pushInboundData(chunk: Uint8Array): void {
    if (this.readableEnded || this.destroyed) return
    const buf = Buffer.from(chunk)
    if (this.readableLength + buf.byteLength > this.options.maxReadBufferBytes) {
      this.destroy(new DNError('RESOURCE_LIMIT', 'DERP stream receive buffer limit exceeded'))
      return
    }
    const ok = this.push(buf)
    if (ok) {
      this.options.onReadConsumed(buf.byteLength)
    } else {
      this.pendingCreditBytes += buf.byteLength
    }
  }

  endReadable(): void {
    if (!this.readableEnded && !this.destroyed) {
      this.push(null)
    }
  }

  destroyFromSession(error: Error): void {
    this.sessionDestroyed = true
    if (this.listenerCount('error') === 0) {
      this.destroy()
      return
    }
    this.destroy(error)
  }

  override _read(): void {
    if (this.pendingCreditBytes > 0) {
      const credit = this.pendingCreditBytes
      this.pendingCreditBytes = 0
      this.options.onReadConsumed(credit)
    }
  }

  override _write(chunk: Uint8Array, _encoding: BufferEncoding, callback: (error?: Error | null) => void): void {
    void this.options.writeData(chunk).then(
      () => callback(),
      (error) => callback(error instanceof Error ? error : new Error(String(error))),
    )
  }

  override _final(callback: (error?: Error | null) => void): void {
    void this.options.endWrite().then(
      () => callback(),
      (error) => callback(error instanceof Error ? error : new Error(String(error))),
    )
  }

  override _destroy(error: Error | null, callback: (error?: Error | null) => void): void {
    if (!this.sessionDestroyed) {
      this.options.abortStream(error ?? new DNError('CHANNEL_CLOSED', 'DERP stream destroyed'))
    }
    callback(error)
  }
}

const EMPTY_BYTES = new Uint8Array(0)

function raceAbort<T>(promise: Promise<T>, signal?: AbortSignal): Promise<T> {
  if (!signal) return promise
  if (signal.aborted) return Promise.reject(new DNError('CANCELLED', 'DERP operation was cancelled'))
  return new Promise<T>((resolve, reject) => {
    const onAbort = () => {
      cleanup()
      reject(new DNError('CANCELLED', 'DERP operation was cancelled'))
    }
    const cleanup = () => signal.removeEventListener('abort', onAbort)
    signal.addEventListener('abort', onAbort, { once: true })
    promise.then(
      (value) => {
        cleanup()
        resolve(value)
      },
      (error) => {
        cleanup()
        reject(error)
      },
    )
  })
}

function raceAbortTimeout<T>(promise: Promise<T>, signal?: AbortSignal, timeoutMs?: number): Promise<T> {
  if (timeoutMs === undefined) return raceAbort(promise, signal)
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), Math.max(1, timeoutMs))
  const onOuterAbort = () => controller.abort()
  signal?.addEventListener('abort', onOuterAbort, { once: true })
  return raceAbort(promise, controller.signal)
    .catch((error) => {
      if (controller.signal.aborted && !signal?.aborted) {
        throw new DNError('CONNECT_TIMEOUT', 'DERP operation timed out', { cause: error })
      }
      throw error
    })
    .finally(() => {
      clearTimeout(timer)
      signal?.removeEventListener('abort', onOuterAbort)
    })
}

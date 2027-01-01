import { randomBytes } from 'node:crypto'
import { DNError } from '../../../errors.js'
import {
  DERP_KEY_BYTES,
  NACL_NONCE_BYTES,
  naclBoxOpen,
  naclBoxSeal,
} from './crypto.js'

/** Official Tailscale DERP v2 protocol version. */
export const DERP_PROTOCOL_VERSION = 2

/** 5-byte DERP frame header: 1-byte frame type + 4-byte big-endian payload length. */
export const DERP_HEADER_BYTES = 5

/** Official Tailscale DERP maximum packet payload size (64 KiB). */
export const DERP_MAX_PACKET_SIZE = 64 * 1024

/** Hard cap for any incoming DERP frame payload to bound memory usage. */
export const DERP_MAX_FRAME_BYTES = 256 * 1024

/** Official Tailscale DERP magic bytes: ASCII "DERP" + UTF-8 key glyph (8 bytes). */
export const DERP_MAGIC = Uint8Array.from([0x44, 0x45, 0x52, 0x50, 0xf0, 0x9f, 0x94, 0x91])

export const DerpFrameType = {
  ServerKey: 0x01,
  ClientInfo: 0x02,
  ServerInfo: 0x03,
  SendPacket: 0x04,
  RecvPacket: 0x05,
  KeepAlive: 0x06,
  NotePreferred: 0x07,
  PeerGone: 0x08,
  PeerPresent: 0x09,
  Ping: 0x12,
  Pong: 0x13,
  Health: 0x14,
  Restarting: 0x15,
} as const

export type DerpFrameTypeCode = (typeof DerpFrameType)[keyof typeof DerpFrameType]

export const DerpPeerGoneReason = {
  Disconnected: 0x00,
  NotHere: 0x01,
} as const

export type DerpPeerGoneReasonCode = (typeof DerpPeerGoneReason)[keyof typeof DerpPeerGoneReason]

export interface DerpClientInfoPayload {
  readonly version: number
  readonly canAckPings?: boolean
  readonly isProber?: boolean
  readonly meshKey?: string
}

export interface DerpServerInfoPayload {
  readonly version?: number
  readonly tokenBucketBytesPerSecond?: number
  readonly tokenBucketBytesBurst?: number
  readonly [key: string]: unknown
}

export interface DerpRawFrame {
  readonly type: number
  readonly payload: Uint8Array
}

export type DerpDecodedFrame =
  | { readonly kind: 'recv-packet'; readonly srcKey: Uint8Array; readonly packet: Uint8Array }
  | { readonly kind: 'keep-alive' }
  | { readonly kind: 'peer-gone'; readonly peerKey: Uint8Array; readonly reason: DerpPeerGoneReasonCode }
  | { readonly kind: 'peer-present'; readonly peerKey: Uint8Array }
  | { readonly kind: 'ping'; readonly data: Uint8Array }
  | { readonly kind: 'pong'; readonly data: Uint8Array }
  | { readonly kind: 'health'; readonly problem: string }
  | { readonly kind: 'restarting'; readonly reconnectInMs: number; readonly tryForMs: number }
  | { readonly kind: 'unknown'; readonly type: number; readonly payload: Uint8Array }

export function encodeDerpFrame(type: number, payload: Uint8Array = EMPTY_BYTES): Buffer {
  const frame = Buffer.allocUnsafe(DERP_HEADER_BYTES + payload.byteLength)
  frame[0] = type & 0xff
  frame.writeUInt32BE(payload.byteLength, 1)
  if (payload.byteLength > 0) {
    frame.set(payload, DERP_HEADER_BYTES)
  }
  return frame
}

export function encodeClientInfoFrame(
  clientPublicKey: Uint8Array,
  serverPublicKey: Uint8Array,
  clientSecretKey: Uint8Array,
  info: DerpClientInfoPayload = { version: DERP_PROTOCOL_VERSION, canAckPings: true },
): Buffer {
  if (clientPublicKey.byteLength !== DERP_KEY_BYTES) {
    throw new DNError('FRAME_INVALID', 'DERP client public key must be 32 bytes')
  }
  const jsonBytes = Buffer.from(JSON.stringify(info), 'utf8')
  const nonce = randomBytes(NACL_NONCE_BYTES)
  const sealed = naclBoxSeal(jsonBytes, nonce, serverPublicKey, clientSecretKey)
  const payload = Buffer.allocUnsafe(DERP_KEY_BYTES + NACL_NONCE_BYTES + sealed.byteLength)
  payload.set(clientPublicKey, 0)
  payload.set(nonce, DERP_KEY_BYTES)
  payload.set(sealed, DERP_KEY_BYTES + NACL_NONCE_BYTES)
  return encodeDerpFrame(DerpFrameType.ClientInfo, payload)
}

export function encodeSendPacketFrame(dstKey: Uint8Array, packet: Uint8Array): Buffer {
  if (dstKey.byteLength !== DERP_KEY_BYTES) {
    throw new DNError('FRAME_INVALID', 'DERP destination key must be 32 bytes')
  }
  if (packet.byteLength > DERP_MAX_PACKET_SIZE) {
    throw new DNError(
      'MESSAGE_TOO_LARGE',
      `DERP packet size ${packet.byteLength} exceeds max packet size ${DERP_MAX_PACKET_SIZE}`,
    )
  }
  const payload = Buffer.allocUnsafe(DERP_KEY_BYTES + packet.byteLength)
  payload.set(dstKey, 0)
  payload.set(packet, DERP_KEY_BYTES)
  return encodeDerpFrame(DerpFrameType.SendPacket, payload)
}

export function encodeKeepAliveFrame(): Buffer {
  return encodeDerpFrame(DerpFrameType.KeepAlive)
}

export function encodeNotePreferredFrame(preferred: boolean): Buffer {
  return encodeDerpFrame(DerpFrameType.NotePreferred, Uint8Array.from([preferred ? 0x01 : 0x00]))
}

export function encodePingFrame(data: Uint8Array): Buffer {
  if (data.byteLength !== 8) {
    throw new DNError('FRAME_INVALID', 'DERP ping payload must be 8 bytes')
  }
  return encodeDerpFrame(DerpFrameType.Ping, data)
}

export function encodePongFrame(data: Uint8Array): Buffer {
  if (data.byteLength !== 8) {
    throw new DNError('FRAME_INVALID', 'DERP pong payload must be 8 bytes')
  }
  return encodeDerpFrame(DerpFrameType.Pong, data)
}

export function decodeServerKeyPayload(payload: Uint8Array): Uint8Array {
  if (payload.byteLength < DERP_MAGIC.byteLength + DERP_KEY_BYTES) {
    throw new DNError('FRAME_INVALID', 'DERP FrameServerKey payload is too short')
  }
  for (let i = 0; i < DERP_MAGIC.byteLength; i++) {
    if (payload[i] !== DERP_MAGIC[i]) {
      throw new DNError('FRAME_INVALID', 'DERP FrameServerKey magic mismatch')
    }
  }
  return Uint8Array.from(payload.subarray(DERP_MAGIC.byteLength, DERP_MAGIC.byteLength + DERP_KEY_BYTES))
}

export function decodeServerInfoPayload(
  payload: Uint8Array,
  serverPublicKey: Uint8Array,
  clientSecretKey: Uint8Array,
): DerpServerInfoPayload {
  if (payload.byteLength <= NACL_NONCE_BYTES) {
    throw new DNError('FRAME_INVALID', 'DERP FrameServerInfo payload is too short')
  }
  const nonce = payload.subarray(0, NACL_NONCE_BYTES)
  const boxed = payload.subarray(NACL_NONCE_BYTES)
  const decrypted = naclBoxOpen(boxed, nonce, serverPublicKey, clientSecretKey)
  try {
    const parsed = JSON.parse(Buffer.from(decrypted).toString('utf8')) as unknown
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('ServerInfo is not a JSON object')
    }
    return parsed as DerpServerInfoPayload
  } catch (error) {
    throw new DNError('FRAME_INVALID', 'DERP FrameServerInfo JSON is invalid', { cause: error })
  }
}

export function decodeDerpFrame(raw: DerpRawFrame): DerpDecodedFrame {
  const { type, payload } = raw
  switch (type) {
    case DerpFrameType.RecvPacket: {
      if (payload.byteLength < DERP_KEY_BYTES) {
        throw new DNError('FRAME_INVALID', 'DERP FrameRecvPacket is too short')
      }
      if (payload.byteLength - DERP_KEY_BYTES > DERP_MAX_PACKET_SIZE) {
        throw new DNError('MESSAGE_TOO_LARGE', 'DERP FrameRecvPacket exceeds max packet size')
      }
      return {
        kind: 'recv-packet',
        srcKey: Uint8Array.from(payload.subarray(0, DERP_KEY_BYTES)),
        packet: Uint8Array.from(payload.subarray(DERP_KEY_BYTES)),
      }
    }
    case DerpFrameType.KeepAlive:
      return { kind: 'keep-alive' }
    case DerpFrameType.PeerGone: {
      if (payload.byteLength < DERP_KEY_BYTES) {
        throw new DNError('FRAME_INVALID', 'DERP FramePeerGone is too short')
      }
      const rawReason = payload.byteLength > DERP_KEY_BYTES ? payload[DERP_KEY_BYTES] : DerpPeerGoneReason.Disconnected
      const reason: DerpPeerGoneReasonCode = rawReason === DerpPeerGoneReason.NotHere
        ? DerpPeerGoneReason.NotHere
        : DerpPeerGoneReason.Disconnected
      return {
        kind: 'peer-gone',
        peerKey: Uint8Array.from(payload.subarray(0, DERP_KEY_BYTES)),
        reason,
      }
    }
    case DerpFrameType.PeerPresent: {
      if (payload.byteLength < DERP_KEY_BYTES) {
        throw new DNError('FRAME_INVALID', 'DERP FramePeerPresent is too short')
      }
      return {
        kind: 'peer-present',
        peerKey: Uint8Array.from(payload.subarray(0, DERP_KEY_BYTES)),
      }
    }
    case DerpFrameType.Ping: {
      if (payload.byteLength !== 8) {
        throw new DNError('FRAME_INVALID', 'DERP FramePing must be 8 bytes')
      }
      return { kind: 'ping', data: Uint8Array.from(payload) }
    }
    case DerpFrameType.Pong: {
      if (payload.byteLength !== 8) {
        throw new DNError('FRAME_INVALID', 'DERP FramePong must be 8 bytes')
      }
      return { kind: 'pong', data: Uint8Array.from(payload) }
    }
    case DerpFrameType.Health:
      return { kind: 'health', problem: Buffer.from(payload).toString('utf8') }
    case DerpFrameType.Restarting: {
      if (payload.byteLength < 8) {
        throw new DNError('FRAME_INVALID', 'DERP FrameRestarting is too short')
      }
      const view = Buffer.from(payload.buffer, payload.byteOffset, payload.byteLength)
      return {
        kind: 'restarting',
        reconnectInMs: view.readUInt32BE(0),
        tryForMs: view.readUInt32BE(4),
      }
    }
    default:
      return { kind: 'unknown', type, payload }
  }
}

/**
 * Incremental streaming parser for Tailscale DERP v2 wire frames.
 */
export class DerpFrameParser {
  private readonly maxFrameBytes: number
  private chunks: Buffer[] = []
  private bufferedBytes = 0

  constructor(maxFrameBytes = DERP_MAX_FRAME_BYTES) {
    this.maxFrameBytes = maxFrameBytes
  }

  push(chunk: Uint8Array): DerpRawFrame[] {
    if (chunk.byteLength === 0) return []
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength)
    this.chunks.push(buf)
    this.bufferedBytes += buf.byteLength

    const frames: DerpRawFrame[] = []
    if (this.bufferedBytes < DERP_HEADER_BYTES) return frames

    let combined = this.chunks.length === 1 ? this.chunks[0]! : Buffer.concat(this.chunks, this.bufferedBytes)
    let offset = 0

    while (combined.byteLength - offset >= DERP_HEADER_BYTES) {
      const type = combined[offset]!
      const length = combined.readUInt32BE(offset + 1)
      if (length > this.maxFrameBytes) {
        this.reset()
        throw new DNError('FRAME_INVALID', `DERP frame length ${length} exceeds limit ${this.maxFrameBytes}`)
      }
      if (combined.byteLength - offset < DERP_HEADER_BYTES + length) {
        break
      }
      const payloadStart = offset + DERP_HEADER_BYTES
      const payloadEnd = payloadStart + length
      frames.push({
        type,
        payload: Uint8Array.from(combined.subarray(payloadStart, payloadEnd)),
      })
      offset = payloadEnd
    }

    if (offset === combined.byteLength) {
      this.chunks = []
      this.bufferedBytes = 0
    } else if (offset > 0) {
      const remainder = Buffer.from(combined.subarray(offset))
      this.chunks = [remainder]
      this.bufferedBytes = remainder.byteLength
    } else {
      this.chunks = [combined]
    }
    return frames
  }

  reset(): void {
    this.chunks = []
    this.bufferedBytes = 0
  }
}

const EMPTY_BYTES = new Uint8Array(0)

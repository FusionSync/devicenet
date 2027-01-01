import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createPublicKey,
  hkdfSync,
  randomBytes,
  timingSafeEqual,
  verify,
  type KeyObject,
} from 'node:crypto'
import { hsalsa, xsalsa20poly1305 } from '@noble/ciphers/salsa.js'
import { x25519 } from '@noble/curves/ed25519.js'
import type * as C from '../../../contracts/index.js'
import { DNError } from '../../../errors.js'
import { deriveDeviceId } from '../../../internal/identity.js'
import { consumeNativeKey } from '../../../internal/native-identity.js'

export const DERP_KEY_BYTES = 32
export const NACL_NONCE_BYTES = 24
export const NACL_OVERHEAD_BYTES = 16
export const E2E_PROTOCOL_VERSION = 2
export const E2E_CIPHER_ALGORITHM = 'aes-256-gcm'
export const BORINGSSL_SAFE_AEAD_CIPHERS = ['aes-256-gcm', 'aes-192-gcm', 'aes-128-gcm'] as const
export const E2E_AUTH_TAG_BYTES = 16
export const E2E_SESSION_ID_BYTES = 16

const SPKI_ED25519_PREFIX = Uint8Array.from([
  0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
])
const DERP_NODE_KEY_SALT = Buffer.from('devicenet-derp-node-key-v1', 'utf8')
const DERP_NODE_KEY_INFO = Buffer.from('curve25519', 'utf8')
const E2E_TRANSCRIPT_DOMAIN = Buffer.from('devicenet-derp-e2e-v2', 'utf8')
const E2E_KEY_I2R_INFO = Buffer.from('devicenet-derp-e2e-i2r-v2', 'utf8')
const E2E_KEY_R2I_INFO = Buffer.from('devicenet-derp-e2e-r2i-v2', 'utf8')

// "expand 32-byte k" in raw bytes, viewed as 4 uint32 words matching @noble/ciphers hsalsa().
const HSALSA_SIGMA_BYTES = Uint8Array.from(Buffer.from('expand 32-byte k', 'ascii'))
const HSALSA_SIGMA_WORDS = new Uint32Array(
  HSALSA_SIGMA_BYTES.buffer,
  HSALSA_SIGMA_BYTES.byteOffset,
  4,
)
const HSALSA_ZERO_NONCE = new Uint32Array(4)

export interface DerpKeyPair {
  readonly secretKey: Uint8Array
  readonly publicKey: Uint8Array
}

export interface E2ESessionKeys {
  readonly initiatorToResponder: Uint8Array
  readonly responderToInitiator: Uint8Array
}

export interface DerpE2ECrypto {
  readonly seal: typeof sealE2EFrame
  readonly open: typeof openE2EFrame
}

/**
 * NaCl crypto_box_beforenm: Curve25519 ECDH followed by HSalsa20 with a zero nonce.
 * Matches Go's golang.org/x/crypto/nacl/box.Precompute used by Tailscale DERP v2.
 */
export function naclBoxBeforeNm(peerPublicKey: Uint8Array, localSecretKey: Uint8Array): Uint8Array {
  if (peerPublicKey.byteLength !== DERP_KEY_BYTES) {
    throw new DNError('FRAME_INVALID', 'NaCl box peer public key must be 32 bytes')
  }
  if (localSecretKey.byteLength !== DERP_KEY_BYTES) {
    throw new DNError('FRAME_INVALID', 'NaCl box secret key must be 32 bytes')
  }
  const shared = x25519.getSharedSecret(localSecretKey, peerPublicKey)
  const alignedShared = new Uint8Array(DERP_KEY_BYTES)
  alignedShared.set(shared)
  const keyWords = new Uint32Array(alignedShared.buffer, 0, 8)
  const outWords = new Uint32Array(8)
  hsalsa(HSALSA_SIGMA_WORDS, keyWords, HSALSA_ZERO_NONCE, outWords)
  return Uint8Array.from(new Uint8Array(outWords.buffer, 0, DERP_KEY_BYTES))
}

export function naclBoxSealAfterNm(
  plaintext: Uint8Array,
  nonce: Uint8Array,
  sharedKey: Uint8Array,
): Uint8Array {
  if (nonce.byteLength !== NACL_NONCE_BYTES) {
    throw new DNError('FRAME_INVALID', 'NaCl box nonce must be 24 bytes')
  }
  if (sharedKey.byteLength !== DERP_KEY_BYTES) {
    throw new DNError('FRAME_INVALID', 'NaCl box shared key must be 32 bytes')
  }
  return Uint8Array.from(xsalsa20poly1305(sharedKey, nonce).encrypt(plaintext))
}

export function naclBoxOpenAfterNm(
  ciphertext: Uint8Array,
  nonce: Uint8Array,
  sharedKey: Uint8Array,
): Uint8Array {
  if (nonce.byteLength !== NACL_NONCE_BYTES) {
    throw new DNError('FRAME_INVALID', 'NaCl box nonce must be 24 bytes')
  }
  if (sharedKey.byteLength !== DERP_KEY_BYTES) {
    throw new DNError('FRAME_INVALID', 'NaCl box shared key must be 32 bytes')
  }
  if (ciphertext.byteLength < NACL_OVERHEAD_BYTES) {
    throw new DNError('FRAME_INVALID', 'NaCl box ciphertext is truncated')
  }
  try {
    return Uint8Array.from(xsalsa20poly1305(sharedKey, nonce).decrypt(ciphertext))
  } catch (error) {
    throw new DNError('FRAME_INVALID', 'NaCl box decryption failed', { cause: error })
  }
}

export function naclBoxSeal(
  plaintext: Uint8Array,
  nonce: Uint8Array,
  peerPublicKey: Uint8Array,
  localSecretKey: Uint8Array,
): Uint8Array {
  const sharedKey = naclBoxBeforeNm(peerPublicKey, localSecretKey)
  return naclBoxSealAfterNm(plaintext, nonce, sharedKey)
}

export function naclBoxOpen(
  ciphertext: Uint8Array,
  nonce: Uint8Array,
  peerPublicKey: Uint8Array,
  localSecretKey: Uint8Array,
): Uint8Array {
  const sharedKey = naclBoxBeforeNm(peerPublicKey, localSecretKey)
  return naclBoxOpenAfterNm(ciphertext, nonce, sharedKey)
}

/**
 * Derives a deterministic Curve25519 DERP node keypair from the device's Ed25519 identity.
 * Never exports or reuses raw Ed25519 private material directly on the wire.
 */
export async function deriveDerpNodeKeyPair(localKey: C.DNIdentityKeyHolder): Promise<DerpKeyPair> {
  const nativeSeed = consumeNativeKey(localKey, (value) => extractEd25519Seed(value))
  const ikm = nativeSeed ?? await localKey.sign(DERP_NODE_KEY_SALT)
  const derived = new Uint8Array(hkdfSync('sha256', ikm, DERP_NODE_KEY_SALT, DERP_NODE_KEY_INFO, DERP_KEY_BYTES))
  const generated = x25519.keygen(derived)
  return {
    secretKey: Uint8Array.from(generated.secretKey),
    publicKey: Uint8Array.from(generated.publicKey),
  }
}

export function generateEphemeralX25519KeyPair(): DerpKeyPair {
  const generated = x25519.keygen(randomBytes(DERP_KEY_BYTES))
  return {
    secretKey: Uint8Array.from(generated.secretKey),
    publicKey: Uint8Array.from(generated.publicKey),
  }
}

export function computeX25519SharedSecret(localSecretKey: Uint8Array, peerPublicKey: Uint8Array): Uint8Array {
  try {
    return Uint8Array.from(x25519.getSharedSecret(localSecretKey, peerPublicKey))
  } catch (error) {
    throw new DNError('IDENTITY_MISMATCH', 'Invalid ephemeral X25519 peer public key', { cause: error })
  }
}

export function computeE2ETranscriptHash(input: {
  readonly sessionId: Uint8Array
  readonly initiatorEphPub: Uint8Array
  readonly responderEphPub: Uint8Array
  readonly initiatorNonce: string
  readonly responderNonce: string
  readonly initiatorId: C.DeviceId
  readonly responderId: C.DeviceId
  readonly initiatorDerpKeyHex: string
  readonly responderDerpKeyHex: string
  readonly binding: C.DNConnectionBinding
}): Uint8Array {
  const hash = createHash('sha256')
  hash.update(E2E_TRANSCRIPT_DOMAIN)
  hash.update(input.sessionId)
  hash.update(input.initiatorEphPub)
  hash.update(input.responderEphPub)
  hash.update(JSON.stringify([
    input.initiatorNonce,
    input.responderNonce,
    input.initiatorId,
    input.responderId,
    input.initiatorDerpKeyHex,
    input.responderDerpKeyHex,
    input.binding.group,
    input.binding.usage,
  ]))
  return Uint8Array.from(hash.digest())
}

export function deriveE2ESessionKeys(sharedSecret: Uint8Array, transcriptHash: Uint8Array): E2ESessionKeys {
  const initiatorToResponder = new Uint8Array(
    hkdfSync('sha256', sharedSecret, transcriptHash, E2E_KEY_I2R_INFO, 32),
  )
  const responderToInitiator = new Uint8Array(
    hkdfSync('sha256', sharedSecret, transcriptHash, E2E_KEY_R2I_INFO, 32),
  )
  return { initiatorToResponder, responderToInitiator }
}

/**
 * Encrypts an end-to-end DERP payload using AES-256-GCM (supported by both OpenSSL and BoringSSL).
 * Nonce = [direction, 0, 0, 0] + 8-byte big-endian sequence number (12 bytes).
 * AAD = sessionId (16B) + direction (1B) + seq (8B).
 */
export function sealE2EFrame(
  key: Uint8Array,
  seq: number,
  sessionId: Uint8Array,
  direction: 0 | 1 | 2 | 3,
  plaintext: Uint8Array,
): Uint8Array {
  if (key.byteLength !== DERP_KEY_BYTES) {
    throw new DNError('CONNECTION_FAILED', 'DERP E2E encryption key must be 32 bytes')
  }
  if (sessionId.byteLength !== E2E_SESSION_ID_BYTES) {
    throw new DNError('CONNECTION_FAILED', 'DERP E2E session ID must be 16 bytes')
  }
  if (!Number.isSafeInteger(seq) || seq < 0) {
    throw new DNError('CONNECTION_FAILED', 'DERP E2E sequence number must be a non-negative safe integer')
  }
  const nonce = encodeE2ENonce(direction, seq)
  const aad = encodeE2EAad(sessionId, direction, seq)
  try {
    const cipher = createCipheriv(E2E_CIPHER_ALGORITHM, key, nonce, { authTagLength: E2E_AUTH_TAG_BYTES })
    cipher.setAAD(aad)
    const encrypted = cipher.update(plaintext)
    const final = cipher.final()
    const tag = cipher.getAuthTag()
    return Buffer.concat([encrypted, final, tag])
  } catch (error) {
    if (error instanceof DNError) throw error
    throw new DNError('CONNECTION_FAILED', 'DERP end-to-end frame encryption failed', { cause: error })
  }
}

/**
 * Decrypts and authenticates an end-to-end DERP payload using AES-256-GCM.
 */
export function openE2EFrame(
  key: Uint8Array,
  seq: number,
  sessionId: Uint8Array,
  direction: 0 | 1 | 2 | 3,
  ciphertextWithTag: Uint8Array,
): Uint8Array {
  if (key.byteLength !== DERP_KEY_BYTES) {
    throw new DNError('FRAME_INVALID', 'DERP E2E decryption key must be 32 bytes')
  }
  if (sessionId.byteLength !== E2E_SESSION_ID_BYTES) {
    throw new DNError('FRAME_INVALID', 'DERP E2E session ID must be 16 bytes')
  }
  if (!Number.isSafeInteger(seq) || seq < 0) {
    throw new DNError('FRAME_INVALID', 'DERP E2E sequence number must be a non-negative safe integer')
  }
  if (ciphertextWithTag.byteLength < E2E_AUTH_TAG_BYTES) {
    throw new DNError('FRAME_INVALID', 'DERP encrypted frame is truncated')
  }
  const ciphertext = ciphertextWithTag.subarray(0, ciphertextWithTag.byteLength - E2E_AUTH_TAG_BYTES)
  const tag = ciphertextWithTag.subarray(ciphertextWithTag.byteLength - E2E_AUTH_TAG_BYTES)
  const nonce = encodeE2ENonce(direction, seq)
  const aad = encodeE2EAad(sessionId, direction, seq)
  try {
    const decipher = createDecipheriv(E2E_CIPHER_ALGORITHM, key, nonce, { authTagLength: E2E_AUTH_TAG_BYTES })
    decipher.setAAD(aad)
    decipher.setAuthTag(tag)
    const decrypted = decipher.update(ciphertext)
    const final = decipher.final()
    return Uint8Array.from(Buffer.concat([decrypted, final]))
  } catch (error) {
    if (error instanceof DNError) throw error
    throw new DNError('FRAME_INVALID', 'DERP end-to-end frame authentication failed', { cause: error })
  }
}

export function verifyDeviceIdentity(id: string, encodedPublicKey: string): Uint8Array | undefined {
  try {
    const raw = fromBase64Url(encodedPublicKey)
    if (raw.byteLength !== 32 || deriveDeviceId(raw) !== id) return undefined
    return raw
  } catch {
    return undefined
  }
}

export function verifyEd25519Signature(
  encodedPublicKey: string,
  payload: string | Uint8Array,
  encodedSignature: string,
): boolean {
  try {
    const raw = fromBase64Url(encodedPublicKey)
    if (raw.byteLength !== 32) return false
    const key = createPublicKey({
      key: Buffer.concat([SPKI_ED25519_PREFIX, raw]),
      format: 'der',
      type: 'spki',
    })
    const data = typeof payload === 'string' ? Buffer.from(payload, 'utf8') : Buffer.from(payload)
    return verify(null, data, key, Buffer.from(fromBase64Url(encodedSignature)))
  } catch {
    return false
  }
}

export function canonicalJson(value: object): string {
  return JSON.stringify(value, Object.keys(value).sort())
}

export function toBase64Url(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('base64url')
}

export function fromBase64Url(value: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]*$/.test(value)) {
    throw new DNError('FRAME_INVALID', 'Invalid base64url encoding')
  }
  return Uint8Array.from(Buffer.from(value, 'base64url'))
}

export function toHex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('hex')
}

export function fromHex(value: string, expectedBytes?: number): Uint8Array {
  if (!/^[0-9a-fA-F]*$/.test(value) || value.length % 2 !== 0) {
    throw new DNError('FRAME_INVALID', 'Invalid hex encoding')
  }
  if (expectedBytes !== undefined && value.length !== expectedBytes * 2) {
    throw new DNError('FRAME_INVALID', `Expected ${expectedBytes}-byte hex string`)
  }
  return Uint8Array.from(Buffer.from(value, 'hex'))
}

export function keysEqual(a: Uint8Array, b: Uint8Array): boolean {
  return a.byteLength === b.byteLength && timingSafeEqual(a, b)
}

function encodeE2ENonce(direction: 0 | 1 | 2 | 3, seq: number): Buffer {
  const nonce = Buffer.alloc(12)
  nonce[0] = direction
  nonce.writeBigUInt64BE(BigInt(seq), 4)
  return nonce
}

function encodeE2EAad(sessionId: Uint8Array, direction: 0 | 1 | 2 | 3, seq: number): Buffer {
  const aad = Buffer.alloc(E2E_SESSION_ID_BYTES + 1 + 8)
  aad.set(sessionId, 0)
  aad[E2E_SESSION_ID_BYTES] = direction
  aad.writeBigUInt64BE(BigInt(seq), E2E_SESSION_ID_BYTES + 1)
  return aad
}

function extractEd25519Seed(value: unknown): Uint8Array | undefined {
  if (!value || typeof value !== 'object' || !('asymmetricKeyType' in value)) return undefined
  const key = value as KeyObject
  if (key.asymmetricKeyType !== 'ed25519') return undefined
  const jwk = key.export({ format: 'jwk' }) as { d?: string }
  if (typeof jwk.d !== 'string') return undefined
  return Uint8Array.from(Buffer.from(jwk.d, 'base64url'))
}

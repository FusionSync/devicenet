import { AsyncLocalStorage } from 'node:async_hooks'
import { isIP, SocketAddress } from 'node:net'
import { StunProtocol, type Message } from 'werift'

/** RFC 5389 STUN Binding method (`0x0001`). */
export const STUN_METHOD_BINDING = 0x0001

/** RFC 5389 STUN Request class (`0x0000`). */
export const STUN_CLASS_REQUEST = 0x0000

/**
 * Default RFC 5389 `SOFTWARE` (`0x8022`) attribute value appended to outbound
 * unauthenticated STUN Binding Requests for Tailscale `derper` built-in STUN compatibility.
 */
export const DEFAULT_DERP_STUN_SOFTWARE = 'tailnode'

const PROTECTED_REQUEST_ATTRIBUTES = new Set([
  'MESSAGE-INTEGRITY',
  'MESSAGE-INTEGRITY-SHA256',
  'USERNAME',
  'USERHASH',
  'PRIORITY',
  'ICE-CONTROLLING',
  'ICE-CONTROLLED',
  'USE-CANDIDATE',
])

const HOOK_STATE_SYMBOL = Symbol.for('devicenet.werift.derpStunCompatState')

interface DerpStunHookState {
  originalRequest: StunProtocol['request']
  wrappedRequest: StunProtocol['request']
  software: string
}

type StunProtocolPrototypeWithState = typeof StunProtocol.prototype & {
  [HOOK_STATE_SYMBOL]?: DerpStunHookState
}

const compatEnabledStorage = new AsyncLocalStorage<boolean>()

export interface InstallDerpStunCompatOptions {
  /**
   * Custom RFC 5389 `SOFTWARE` (`0x8022`) attribute value.
   * Defaults to `'tailnode'`.
   */
  readonly software?: string
}

export interface AugmentDerpStunBindingRequestOptions {
  /** Integrity key passed to `StunProtocol.prototype.request`, if any. */
  readonly integrityKey?: Buffer
  /** Custom `SOFTWARE` attribute value (defaults to `'tailnode'`). */
  readonly software?: string
}

/**
 * Returns `true` only for outbound unauthenticated STUN Binding Requests
 * (`method === 0x0001`, `class === 0x0000`, no `integrityKey`, no credential or
 * ICE connectivity-check attributes). TURN requests, STUN responses/indications,
 * and ICE connectivity checks always return `false`.
 */
export function isUnauthenticatedStunBindingRequest(
  request: Message | undefined | null,
  integrityKey?: Buffer,
): request is Message {
  if (integrityKey !== undefined) return false
  if (!request || typeof request !== 'object') return false
  if (request.messageMethod !== STUN_METHOD_BINDING) return false
  if (request.messageClass !== STUN_CLASS_REQUEST) return false
  const keys = request.attributesKeys
  if (!Array.isArray(keys)) return false
  for (const key of keys) {
    if (PROTECTED_REQUEST_ATTRIBUTES.has(key)) return false
  }
  return true
}

/**
 * Appends RFC 5389 `SOFTWARE` (if absent) and CRC32 `FINGERPRINT` (if absent) to an
 * outbound unauthenticated STUN Binding Request.
 *
 * Returns `true` when the message was augmented, or `false` when skipped (e.g.
 * authenticated ICE connectivity checks, TURN requests, responses, or messages
 * that already carry a `FINGERPRINT` attribute).
 */
export function augmentDerpStunBindingRequest(
  request: Message,
  options?: AugmentDerpStunBindingRequestOptions,
): boolean {
  if (!isUnauthenticatedStunBindingRequest(request, options?.integrityKey)) {
    return false
  }
  const keys = request.attributesKeys
  // Never append attributes after an existing FINGERPRINT (RFC 5389 Section 15.5).
  if (keys.includes('FINGERPRINT')) {
    return false
  }
  if (!keys.includes('SOFTWARE')) {
    const software = options?.software ?? DEFAULT_DERP_STUN_SOFTWARE
    if (software.length > 0) {
      request.setAttribute('SOFTWARE', software)
    }
  }
  request.addFingerprint()
  return true
}

/**
 * Normalizes an IPv4-mapped IPv6 address (RFC 4291 Section 2.5.5.2, e.g.
 * `::ffff:c0a8:28f` or `::ffff:192.168.2.143` returned by dual-stack STUN
 * servers such as Tailscale `derper`) back to dotted-quad IPv4 (`192.168.2.143`)
 * so IPv4 UDP ICE sockets can pair server-reflexive candidates cleanly.
 *
 * Native IPv4 and genuine IPv6 addresses are returned unchanged.
 */
export function normalizeStunMappedHost(host: string): string {
  if (isIP(host) !== 6) return host
  try {
    const canonical = new SocketAddress({ address: host, family: 'ipv6' }).address
    if (canonical.startsWith('::ffff:')) {
      const ipv4 = canonical.slice('::ffff:'.length)
      if (isIP(ipv4) === 4) return ipv4
    }
  } catch {
    // Keep the original host string if SocketAddress rejects it.
  }
  return host
}

/**
 * Unmaps IPv4-mapped IPv6 addresses inside `XOR-MAPPED-ADDRESS` / `MAPPED-ADDRESS`
 * on an unauthenticated STUN Binding Response.
 */
export function normalizeDerpStunBindingResponse(response: Message | undefined | null): boolean {
  if (!response || typeof response !== 'object') return false
  let changed = false
  for (const attrName of ['XOR-MAPPED-ADDRESS', 'MAPPED-ADDRESS'] as const) {
    const value = response.getAttributeValue(attrName)
    if (Array.isArray(value) && typeof value[0] === 'string' && typeof value[1] === 'number') {
      const normalized = normalizeStunMappedHost(value[0])
      if (normalized !== value[0]) {
        response.setAttribute(attrName, [normalized, value[1]])
        changed = true
      }
    }
  }
  return changed
}

/**
 * Idempotently installs the runtime compatibility hook on `werift`'s
 * `StunProtocol.prototype.request` so outbound unauthenticated STUN Binding Requests
 * include standard RFC 5389 `SOFTWARE = "tailnode"` and CRC32 `FINGERPRINT` attributes.
 *
 * Safe to call repeatedly: never double-wraps `StunProtocol.prototype.request` and
 * never mutates authenticated ICE connectivity checks, TURN requests, or STUN responses.
 */
export function installDerpStunCompat(options?: InstallDerpStunCompatOptions): void {
  const proto = StunProtocol.prototype as StunProtocolPrototypeWithState
  const existing = proto[HOOK_STATE_SYMBOL]
  if (existing && proto.request === existing.wrappedRequest) {
    if (options?.software !== undefined) {
      existing.software = options.software
    }
    return
  }

  const originalRequest = proto.request
  const state: DerpStunHookState = {
    originalRequest,
    wrappedRequest: undefined as unknown as StunProtocol['request'],
    software: options?.software ?? DEFAULT_DERP_STUN_SOFTWARE,
  }

  const wrappedRequest: StunProtocol['request'] = function (
    this: StunProtocol,
    request,
    addr,
    integrityKey,
    retransmissionsOrOptions,
    onRequestSent,
  ) {
    const enabled = compatEnabledStorage.getStore() !== false
    const isUnauthenticatedBinding =
      enabled && isUnauthenticatedStunBindingRequest(request, integrityKey)
    if (isUnauthenticatedBinding) {
      augmentDerpStunBindingRequest(request, {
        integrityKey,
        software: state.software,
      })
    }
    const pending = state.originalRequest.call(
      this,
      request,
      addr,
      integrityKey,
      retransmissionsOrOptions,
      onRequestSent,
    )
    if (!isUnauthenticatedBinding) {
      return pending
    }
    return pending.then((result) => {
      if (Array.isArray(result) && result[0]) {
        normalizeDerpStunBindingResponse(result[0])
      }
      return result
    })
  }

  state.wrappedRequest = wrappedRequest
  proto.request = wrappedRequest
  proto[HOOK_STATE_SYMBOL] = state
}

/**
 * Restores `werift`'s original `StunProtocol.prototype.request` if the DERP STUN
 * compatibility hook is currently installed.
 */
export function uninstallDerpStunCompat(): void {
  const proto = StunProtocol.prototype as StunProtocolPrototypeWithState
  const existing = proto[HOOK_STATE_SYMBOL]
  if (!existing) return
  if (proto.request === existing.wrappedRequest) {
    proto.request = existing.originalRequest
  }
  delete proto[HOOK_STATE_SYMBOL]
}

/**
 * Returns `true` if the DERP STUN compatibility hook is currently active on
 * `werift`'s `StunProtocol.prototype.request`.
 */
export function isDerpStunCompatInstalled(): boolean {
  const proto = StunProtocol.prototype as StunProtocolPrototypeWithState
  const existing = proto[HOOK_STATE_SYMBOL]
  return existing !== undefined && proto.request === existing.wrappedRequest
}

/**
 * Runs `fn` with DERP STUN compatibility explicitly disabled for its async execution
 * context, even if another provider in the same process enabled the global hook.
 */
export function withDerpStunCompatDisabled<T>(fn: () => T): T {
  return compatEnabledStorage.run(false, fn)
}

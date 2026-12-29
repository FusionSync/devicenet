import assert from 'node:assert/strict'
import { createPublicKey, verify } from 'node:crypto'
import { Duplex } from 'node:stream'
import test from 'node:test'
import { createDeviceNetwork, DNError } from '../dist/index.js'
import {
  DNLocalTrustProvider,
  DNManualDiscoveryProvider,
  DNTcpTransportProvider,
  DNWebRTCTransportProvider,
} from '../dist/builtins/index.js'
import { DNManualSignalingExchange } from '../dist/utilities/index.js'

const SPKI_PREFIX = Uint8Array.from([
  0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
])

function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value)
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`
  const entries = Object.entries(value)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`)
  return `{${entries.join(',')}}`
}

function createMemoryRuntime() {
  let savedKey
  let savedDevices = []
  const discovery = new DNManualDiscoveryProvider({
    load: () => savedDevices,
    save: (records) => { savedDevices = [...records] },
  })
  const runtime = createDeviceNetwork({
    identityStore: {
      load: async () => savedKey,
      save: async (bytes) => { savedKey = Uint8Array.from(bytes) },
    },
    manualDiscovery: discovery,
  })
  runtime.registerDiscovery(discovery)
  runtime.registerTrust({ name: 'allow-all', authorize: () => ({ kind: 'allow' }) })
  return runtime
}

test('DNRuntime.signProof produces domain-separated Ed25519 proof and stays hidden from runtime.api', async () => {
  const runtime = createMemoryRuntime()
  await runtime.start()
  try {
    assert.equal('signProof' in runtime.api, false, 'signProof must NOT be exposed on runtime.api facade')

    const proof = await runtime.signProof({
      purpose: 'devicenet_register',
      nonce: 'nonce-12345',
      expiresAt: Date.now() + 60_000,
      binding: { terminal_id: 'tid-001', boot_id: 'boot-001', enabled: true, seq: 1, opt: null },
    })

    assert.equal(proof.version, 1)
    assert.equal(proof.deviceId, runtime.localIdentity.id)
    assert.equal(proof.publicKey, Buffer.from(runtime.localIdentity.publicKey).toString('base64url'))
    assert.equal(proof.purpose, 'devicenet_register')
    assert.equal(proof.nonce, 'nonce-12345')

    const { signature, ...unsigned } = proof
    const expectedPayload = `dsh-device-network-proof-v1\n${canonicalJson(unsigned)}`
    const rawPub = Buffer.from(proof.publicKey, 'base64url')
    const keyObj = createPublicKey({
      key: Buffer.concat([Buffer.from(SPKI_PREFIX), rawPub]),
      format: 'der',
      type: 'spki',
    })
    const ok = verify(null, Buffer.from(expectedPayload, 'utf8'), keyObj, Buffer.from(signature, 'base64url'))
    assert.equal(ok, true, 'Ed25519 signature over domain-separated canonical JSON must verify')

    for (const reserved of ['offer', 'answer', 'cancel', 'signal']) {
      await assert.rejects(
        () => runtime.signProof({ purpose: reserved, nonce: 'n1', expiresAt: Date.now() + 1000 }),
        (err) => err instanceof DNError && err.code === 'FRAME_INVALID',
        `Reserved signaling purpose "${reserved}" must be rejected`,
      )
    }

    await assert.rejects(
      () => runtime.signProof({ purpose: 'UPPERCASE_INVALID', nonce: 'n1', expiresAt: Date.now() + 1000 }),
      (err) => err instanceof DNError && err.code === 'FRAME_INVALID',
    )

    for (const invalidNum of [1e-7, 1.5, Number.NaN, Number.POSITIVE_INFINITY, Number.MAX_SAFE_INTEGER + 1]) {
      await assert.rejects(
        () => runtime.signProof({
          purpose: 'devicenet_register',
          nonce: 'n-float',
          expiresAt: Date.now() + 1000,
          binding: { bad_num: invalidNum },
        }),
        (err) => err instanceof DNError && err.code === 'FRAME_INVALID',
        `Non-safe-integer binding number "${String(invalidNum)}" must be rejected`,
      )
    }
  } finally {
    await runtime.stop()
  }
})

test('TCP transport reports lan_tcp and force disconnect synchronously aborts active channels with TRUST_EXPIRED', async () => {
  const a = createMemoryRuntime()
  const b = createMemoryRuntime()
  a.registerTransport(new DNTcpTransportProvider({
    name: 'lan-tcp',
    type: 'lan-tcp',
    listen: { host: '127.0.0.1', port: 0 },
    advertiseHosts: ['127.0.0.1'],
    capabilities: { multiplex: true, dedicated: false },
    maxPending: 16,
    dialTimeoutMs: 5_000,
    closeTimeoutMs: 2_000,
    allowDial: () => true,
  }))
  b.registerTransport(new DNTcpTransportProvider({
    name: 'lan-tcp',
    type: 'lan-tcp',
    listen: { host: '127.0.0.1', port: 0 },
    advertiseHosts: ['127.0.0.1'],
    capabilities: { multiplex: true, dedicated: false },
    maxPending: 16,
    dialTimeoutMs: 5_000,
    closeTimeoutMs: 2_000,
    allowDial: () => true,
  }))

  await Promise.all([a.start(), b.start()])
  try {
    a.addDevice({ id: b.localIdentity.id, publicKey: b.localIdentity.publicKey, endpoints: b.getLocalEndpoints() })

    let serverChannelClosedReason = null
    b.handle('hold/v1', (ch) => {
      void ch.closed.then((r) => { serverChannelClosedReason = r })
    })

    const closedEvents = []
    a.subscribe((ev) => {
      if (ev.type === 'connection-closed') closedEvents.push(ev)
    })

    const info = await a.connect(b.localIdentity.id, { group: 'default' })
    assert.equal(info.path?.kind, 'direct')
    assert.equal(info.path?.mechanism, 'tcp')
    assert.equal(info.path?.route, 'lan_tcp')

    const ch = await a.openChannel(b.localIdentity.id, 'hold/v1', { group: 'default', connection: 'shared' })
    const t0 = Date.now()
    await a.disconnect(b.localIdentity.id, { group: 'default', force: true, reason: 'remote_access_disabled' })
    const elapsed = Date.now() - t0

    assert.ok(elapsed < 500, `Force disconnect should complete quickly (<500ms), took ${elapsed}ms`)
    assert.equal(a.getConnections(b.localIdentity.id).length, 0)
    const chClose = await ch.closed
    assert.equal(chClose.kind, 'aborted')
    assert.equal(chClose.error.code, 'TRUST_EXPIRED')
    assert.equal(closedEvents.length, 1)
    assert.equal(closedEvents[0].reason.kind, 'aborted')
    assert.equal(closedEvents[0].reason.error.code, 'TRUST_EXPIRED')
  } finally {
    await Promise.all([a.stop(), b.stop()])
  }
})

test('WebRTC transport resolves webrtc_direct selected ICE candidate pair and supports setIceServers()', async () => {
  const sigA = new DNManualSignalingExchange()
  const sigB = new DNManualSignalingExchange()
  sigA.onOutgoing((text) => { void sigB.importMessage(text) })
  sigB.onOutgoing((text) => { void sigA.importMessage(text) })

  const webrtcA = new DNWebRTCTransportProvider({
    name: 'webrtc',
    type: 'webrtc',
    signaling: sigA,
    iceServers: [],
    iceInterfaceAddresses: { udp4: '127.0.0.1' },
    dialTimeoutMs: 10_000,
  })
  const webrtcB = new DNWebRTCTransportProvider({
    name: 'webrtc',
    type: 'webrtc',
    signaling: sigB,
    iceServers: [],
    iceInterfaceAddresses: { udp4: '127.0.0.1' },
    dialTimeoutMs: 10_000,
  })

  // Verify setIceServers hot-update does not throw and accepts policy
  webrtcA.setIceServers([{ urls: 'stun:127.0.0.1:3478' }], 'all')
  webrtcA.setIceServers([], 'all')

  const a = createMemoryRuntime()
  const b = createMemoryRuntime()
  a.registerTransport(webrtcA)
  b.registerTransport(webrtcB)

  await Promise.all([a.start(), b.start()])
  try {
    a.addDevice({ id: b.localIdentity.id, publicKey: b.localIdentity.publicKey, endpoints: b.getLocalEndpoints() })

    const info = await a.connect(b.localIdentity.id, { group: 'default', transport: 'webrtc' })
    assert.equal(info.path?.kind, 'direct')
    assert.equal(info.path?.mechanism, 'webrtc')
    assert.equal(info.path?.route, 'webrtc_direct')
    assert.ok(info.path?.localCandidateType, 'Expected localCandidateType')
    assert.ok(info.path?.remoteCandidateType, 'Expected remoteCandidateType')
  } finally {
    await Promise.all([a.stop(), b.stop()])
  }
})

test('connection-path-updated event fires when carrier notifies path change', async () => {
  const a = createMemoryRuntime()
  const b = createMemoryRuntime()

  let triggerPathChange
  const customProvider = {
    name: 'custom-path',
    type: 'custom-path',
    capabilities: { multiplex: true, dedicated: false },
    canDial: (ep) => ep.transport === 'custom-path',
    start() {},
    stop() {},
    async dial(_ep, ctx) {
      let currentPath = { kind: 'direct', mechanism: 'webrtc', route: 'webrtc_direct', localCandidateType: 'host', remoteCandidateType: 'host' }
      const listeners = new Set()
      let resolveClosed
      const closed = new Promise((r) => { resolveClosed = r })
      triggerPathChange = (next) => {
        currentPath = next
        for (const l of listeners) l(next)
      }
      return {
        id: 'mock-1',
        remoteIdentity: b.localIdentity,
        binding: ctx.binding,
        capabilities: { multiplex: true, dedicated: false },
        get path() { return { ...currentPath } },
        onPathChange(listener) {
          listeners.add(listener)
          return () => listeners.delete(listener)
        },
        closed,
        async openChannel() { return new Duplex({ read() {}, write(_c, _e, cb) { cb() } }) },
        onChannel() { return () => {} },
        async close() { resolveClosed({ kind: 'normal' }) },
        abort(err) { resolveClosed({ kind: 'aborted', error: { code: 'CONNECTION_LOST', message: err?.message ?? 'aborted' } }) },
      }
    },
  }

  const reg = a.registerTransport(customProvider)
  await Promise.all([a.start(), b.start(), reg.ready])

  try {
    a.addDevice({ id: b.localIdentity.id, publicKey: b.localIdentity.publicKey, endpoints: [{ transport: 'custom-path', address: 'mock' }] })

    const updated = []
    a.subscribe((ev) => {
      if (ev.type === 'connection-path-updated') updated.push(ev.connection.path)
    })

    await a.connect(b.localIdentity.id, { group: 'default', transport: 'custom-path' })
    triggerPathChange({
      kind: 'relay',
      mechanism: 'webrtc',
      route: 'webrtc_turn',
      localCandidateType: 'relay',
      remoteCandidateType: 'host',
      relayUrl: 'turn:turn.example.com:3478',
      rttMs: 42,
    })

    assert.equal(updated.length, 1)
    assert.equal(updated[0].route, 'webrtc_turn')
    assert.equal(updated[0].relayUrl, 'turn:turn.example.com:3478')
    assert.equal(updated[0].rttMs, 42)
  } finally {
    await Promise.all([a.stop(), b.stop()])
  }
})

test('shared connection recovery after failover still emits connection-path-updated and stops on force disconnect', async () => {
  let savedKeyA
  let savedDevicesA = []
  const discoveryA = new DNManualDiscoveryProvider({
    load: () => savedDevicesA,
    save: (records) => { savedDevicesA = [...records] },
  })
  const a = createDeviceNetwork({
    identityStore: {
      load: async () => savedKeyA,
      save: async (bytes) => { savedKeyA = Uint8Array.from(bytes) },
    },
    manualDiscovery: discoveryA,
    reconnect: { enabled: true, initialDelayMs: 50, maxDelayMs: 150 },
    groups: { default: { transportOrder: ['primary-fail', 'fallback-custom'] } },
  })
  a.registerDiscovery(discoveryA)
  a.registerTrust({ name: 'allow-all', authorize: () => ({ kind: 'allow' }) })

  const b = createMemoryRuntime()

  let dialCount = 0
  let abortActiveCarrier
  let triggerFallbackPathChange

  const failingPrimary = {
    name: 'primary-fail',
    type: 'primary-fail',
    capabilities: { multiplex: true, dedicated: false },
    canDial: (ep) => ep.transport === 'primary-fail',
    start() {},
    stop() {},
    async dial() {
      throw new DNError('CONNECTION_FAILED', 'primary failed intentionally')
    },
  }

  const fallbackProvider = {
    name: 'fallback-custom',
    type: 'fallback-custom',
    capabilities: { multiplex: true, dedicated: false },
    canDial: (ep) => ep.transport === 'fallback-custom',
    start() {},
    stop() {},
    async dial(_ep, ctx) {
      dialCount += 1
      let currentPath = { kind: 'direct', mechanism: 'webrtc', route: 'webrtc_direct', localCandidateType: 'host', remoteCandidateType: 'host' }
      const listeners = new Set()
      let resolveClosed
      const closed = new Promise((r) => { resolveClosed = r })
      triggerFallbackPathChange = (next) => {
        currentPath = next
        for (const l of listeners) l(next)
      }
      abortActiveCarrier = () => {
        resolveClosed({ kind: 'aborted', error: { code: 'CONNECTION_LOST', message: 'carrier dropped' } })
      }
      return {
        id: `fallback-${dialCount}`,
        remoteIdentity: b.localIdentity,
        binding: ctx.binding,
        capabilities: { multiplex: true, dedicated: false },
        get path() { return { ...currentPath } },
        onPathChange(listener) {
          listeners.add(listener)
          return () => listeners.delete(listener)
        },
        closed,
        async openChannel() { return new Duplex({ read() {}, write(_c, _e, cb) { cb() } }) },
        onChannel() { return () => {} },
        async close() { resolveClosed({ kind: 'normal' }) },
        abort(err) { resolveClosed({ kind: 'aborted', error: { code: err?.code ?? 'CONNECTION_LOST', message: err?.message ?? 'aborted' } }) },
      }
    },
  }

  const reg1 = a.registerTransport(failingPrimary)
  const reg2 = a.registerTransport(fallbackProvider)
  await Promise.all([a.start(), b.start(), reg1.ready, reg2.ready])

  try {
    a.addDevice({
      id: b.localIdentity.id,
      publicKey: b.localIdentity.publicKey,
      endpoints: [
        { transport: 'primary-fail', address: 'primary' },
        { transport: 'fallback-custom', address: 'fallback' },
      ],
    })

    const opened = []
    const pathUpdates = []
    a.subscribe((ev) => {
      if (ev.type === 'connection-opened') opened.push(ev.connection)
      if (ev.type === 'connection-path-updated') pathUpdates.push(ev.connection)
    })

    // 1. Initial connect fails over from primary-fail to fallback-custom
    const first = await a.connect(b.localIdentity.id, { group: 'default', timeoutMs: 5_000 })
    assert.equal(first.transport, 'fallback-custom')
    assert.equal(dialCount, 1)

    // 2. Drop the carrier -> reconnect option automatically restores shared connection
    abortActiveCarrier()
    const deadline = Date.now() + 5_000
    while (Date.now() < deadline && opened.length < 2) {
      await new Promise((r) => setTimeout(r, 25))
    }
    assert.equal(opened.length, 2, 'Shared connection must recover after carrier drop')
    assert.equal(dialCount, 2)

    // 3. Path change on recovered connection MUST emit connection-path-updated
    triggerFallbackPathChange({
      kind: 'relay',
      mechanism: 'webrtc',
      route: 'webrtc_turn',
      localCandidateType: 'relay',
      remoteCandidateType: 'host',
      relayUrl: 'turn:recovered.example.com:3478',
      rttMs: 28,
    })
    assert.equal(pathUpdates.length, 1)
    assert.equal(pathUpdates[0].path?.route, 'webrtc_turn')
    assert.equal(pathUpdates[0].path?.relayUrl, 'turn:recovered.example.com:3478')

    // 4. Force disconnect MUST clear reconnect request and NOT auto-reconnect
    await a.disconnect(b.localIdentity.id, { group: 'default', force: true, reason: 'remote_access_disabled' })
    await new Promise((r) => setTimeout(r, 250))
    assert.equal(dialCount, 2, 'Force disconnect must cancel reconnect timer and never redial')
    assert.equal(a.getConnections(b.localIdentity.id).length, 0)
  } finally {
    await Promise.all([a.stop(), b.stop()])
  }
})

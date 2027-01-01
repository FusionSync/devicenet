import assert from 'node:assert/strict'
import dgram from 'node:dgram'
import { mkdir, mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { test } from 'node:test'
import { Message, RTCPeerConnection, StunProtocol, parseMessage } from 'werift'

import { createDeviceNetwork } from '../dist/index.js'
import {
  DEFAULT_DERP_STUN_SOFTWARE,
  DNFileIdentityStore,
  DNFileManualDeviceStore,
  DNManualDiscoveryProvider,
  DNWebRTCTransportProvider,
  STUN_CLASS_REQUEST,
  STUN_METHOD_BINDING,
  augmentDerpStunBindingRequest,
  installDerpStunCompat,
  isDerpStunCompatInstalled,
  isUnauthenticatedStunBindingRequest,
  normalizeDerpStunBindingResponse,
  normalizeStunMappedHost,
  uninstallDerpStunCompat,
  withDerpStunCompatDisabled,
} from '../dist/builtins/index.js'
import { DNManualSignalingExchange } from '../dist/utilities/index.js'

const STUN_MAGIC_COOKIE = 0x2112a442
const STUN_FINGERPRINT_XOR = 0x5354554e
const ATTR_SOFTWARE = 0x8022
const ATTR_FINGERPRINT = 0x8028
const ATTR_XOR_MAPPED_ADDRESS = 0x0020

// Independent IEEE 802.3 CRC-32 implementation for verifying RFC 5389 FINGERPRINT bytes.
const CRC32_TABLE = (() => {
  const table = new Uint32Array(256)
  for (let i = 0; i < 256; i++) {
    let c = i
    for (let j = 0; j < 8; j++) {
      c = (c & 1) !== 0 ? (0xedb88320 ^ (c >>> 1)) >>> 0 : (c >>> 1) >>> 0
    }
    table[i] = c
  }
  return table
})()

function computeCrc32(buf) {
  let crc = 0xffffffff
  for (let i = 0; i < buf.length; i++) {
    crc = CRC32_TABLE[(crc ^ buf[i]) & 0xff] ^ (crc >>> 8)
  }
  return (crc ^ 0xffffffff) >>> 0
}

function parseRawStunAttributes(packet) {
  assert.ok(packet.length >= 20, 'STUN packet must be at least 20 bytes')
  assert.equal(packet.readUInt32BE(4), STUN_MAGIC_COOKIE, 'STUN magic cookie mismatch')
  const bodyLen = packet.readUInt16BE(2)
  assert.equal(packet.length, 20 + bodyLen, 'STUN length mismatch')
  const attrs = []
  let offset = 20
  while (offset < packet.length) {
    const type = packet.readUInt16BE(offset)
    const length = packet.readUInt16BE(offset + 2)
    const value = packet.subarray(offset + 4, offset + 4 + length)
    attrs.push({ offset, type, length, value })
    const pad = length % 4 === 0 ? 0 : 4 - (length % 4)
    offset += 4 + length + pad
  }
  return attrs
}

function verifyRfc5389Fingerprint(packet) {
  const attrs = parseRawStunAttributes(packet)
  if (attrs.length === 0) return false
  const last = attrs[attrs.length - 1]
  if (last.type !== ATTR_FINGERPRINT || last.length !== 4) return false
  const wireValue = last.value.readUInt32BE(0)
  const expected = (computeCrc32(packet.subarray(0, last.offset)) ^ STUN_FINGERPRINT_XOR) >>> 0
  return wireValue === expected
}

/**
 * Builds a minimal RFC 5389 Binding Success Response (`0x0101`) with XOR-MAPPED-ADDRESS (IPv4).
 */
function buildMinimalBindingSuccessResponse(transactionId, ip, port) {
  const octets = ip.split('.').map((part) => Number.parseInt(part, 10))
  const xorPort = (port ^ (STUN_MAGIC_COOKIE >>> 16)) & 0xffff
  const ipNum = (((octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]) >>> 0)
  const xorIp = (ipNum ^ STUN_MAGIC_COOKIE) >>> 0

  const attr = Buffer.alloc(12)
  attr.writeUInt16BE(ATTR_XOR_MAPPED_ADDRESS, 0)
  attr.writeUInt16BE(8, 2)
  attr.writeUInt8(0, 4)
  attr.writeUInt8(0x01, 5) // IPv4
  attr.writeUInt16BE(xorPort, 6)
  attr.writeUInt32BE(xorIp, 8)

  const header = Buffer.alloc(20)
  header.writeUInt16BE(0x0101, 0) // Binding Success Response
  header.writeUInt16BE(attr.length, 2)
  header.writeUInt32BE(STUN_MAGIC_COOKIE, 4)
  transactionId.copy(header, 8, 0, 12)
  return Buffer.concat([header, attr])
}

async function startLocalStunServer({ requireDerpAttrs = false, mappedIp = '203.0.113.42', mappedPort } = {}) {
  const socket = dgram.createSocket('udp4')
  const received = []
  socket.on('message', (msg, rinfo) => {
    received.push({ msg: Buffer.from(msg), rinfo })
    if (msg.length < 20 || msg.readUInt16BE(0) !== 0x0001 || msg.readUInt32BE(4) !== STUN_MAGIC_COOKIE) {
      return
    }
    if (requireDerpAttrs) {
      const attrs = parseRawStunAttributes(msg)
      const software = attrs.find((a) => a.type === ATTR_SOFTWARE)
      if (!software || software.value.length === 0) return
      if (!verifyRfc5389Fingerprint(msg)) return
    }
    const txId = msg.subarray(8, 20)
    const response = buildMinimalBindingSuccessResponse(txId, mappedIp, mappedPort ?? rinfo.port)
    socket.send(response, rinfo.port, rinfo.address)
  })
  await new Promise((resolve) => socket.bind(0, '127.0.0.1', resolve))
  const address = socket.address()
  return {
    port: address.port,
    url: `stun:127.0.0.1:${address.port}`,
    received,
    close: () => new Promise((resolve) => socket.close(resolve)),
  }
}

async function createWebRtcRuntime(root, name, signaling, providerOptions = {}) {
  const directory = path.join(root, name)
  await mkdir(directory)
  const manual = new DNManualDiscoveryProvider(new DNFileManualDeviceStore(path.join(directory, 'devices.json')))
  const network = createDeviceNetwork({
    identityStore: new DNFileIdentityStore(path.join(directory, 'identity.key')),
    manualDiscovery: manual,
  })
  network.registerDiscovery(manual)
  network.registerTrust({ name: `allow-${name}`, authorize: () => ({ kind: 'allow' }) })
  network.registerTransport(new DNWebRTCTransportProvider({
    name: `webrtc-${name}`,
    type: 'webrtc-stun-test',
    signaling,
    dialTimeoutMs: 15_000,
    iceInterfaceAddresses: { udp4: '127.0.0.1' },
    ...providerOptions,
  }))
  await network.start()
  return network
}

test('augmentDerpStunBindingRequest appends SOFTWARE="tailnode" and valid CRC32 FINGERPRINT to unauthenticated STUN Binding Requests', () => {
  const request = new Message(STUN_METHOD_BINDING, STUN_CLASS_REQUEST)
  assert.equal(isUnauthenticatedStunBindingRequest(request), true)
  assert.equal(augmentDerpStunBindingRequest(request), true)

  const wire = request.bytes
  const parsed = parseMessage(wire)
  assert.ok(parsed, 'augmented STUN Binding Request must parse cleanly with valid FINGERPRINT')
  assert.equal(parsed.getAttributeValue('SOFTWARE'), DEFAULT_DERP_STUN_SOFTWARE)
  assert.equal(typeof parsed.getAttributeValue('FINGERPRINT'), 'number')

  const rawAttrs = parseRawStunAttributes(wire)
  assert.equal(rawAttrs.length, 2)
  assert.equal(rawAttrs[0].type, ATTR_SOFTWARE)
  assert.equal(rawAttrs[0].value.toString('utf8'), 'tailnode')
  assert.equal(rawAttrs[1].type, ATTR_FINGERPRINT)
  assert.equal(rawAttrs[1].length, 4)
  assert.equal(verifyRfc5389Fingerprint(wire), true)

  // Calling a second time must be a safe no-op (idempotent, no duplicate attributes).
  assert.equal(augmentDerpStunBindingRequest(request), false)
  assert.deepEqual(request.bytes, wire)

  // Preserves custom SOFTWARE attribute if already present, adding only FINGERPRINT.
  const withCustomSoftware = new Message(STUN_METHOD_BINDING, STUN_CLASS_REQUEST)
  withCustomSoftware.setAttribute('SOFTWARE', 'custom-agent')
  assert.equal(augmentDerpStunBindingRequest(withCustomSoftware), true)
  const parsedCustom = parseMessage(withCustomSoftware.bytes)
  assert.ok(parsedCustom)
  assert.equal(parsedCustom.getAttributeValue('SOFTWARE'), 'custom-agent')
  assert.equal(verifyRfc5389Fingerprint(withCustomSoftware.bytes), true)

  // Never mutates a message that already carries FINGERPRINT (avoids invalidating CRC32).
  const preFingerprinted = new Message(STUN_METHOD_BINDING, STUN_CLASS_REQUEST)
  preFingerprinted.addFingerprint()
  const preBytes = Buffer.from(preFingerprinted.bytes)
  assert.equal(augmentDerpStunBindingRequest(preFingerprinted), false)
  assert.deepEqual(preFingerprinted.bytes, preBytes)
  assert.equal(verifyRfc5389Fingerprint(preFingerprinted.bytes), true)

  // IPv4-mapped IPv6 unmapping (dual-stack derper XOR-MAPPED-ADDRESS compatibility).
  assert.equal(normalizeStunMappedHost('::ffff:c0a8:28f'), '192.168.2.143')
  assert.equal(normalizeStunMappedHost('::ffff:192.168.2.143'), '192.168.2.143')
  assert.equal(normalizeStunMappedHost('0:0:0:0:0:ffff:ac11:1'), '172.17.0.1')
  assert.equal(normalizeStunMappedHost('192.168.2.143'), '192.168.2.143')
  assert.equal(normalizeStunMappedHost('2001:db8::1'), '2001:db8::1')
  assert.equal(normalizeStunMappedHost('::1'), '::1')

  const mappedResponse = new Message(STUN_METHOD_BINDING, 0x0100)
  mappedResponse.setAttribute('XOR-MAPPED-ADDRESS', ['::ffff:c0a8:28f', 43210])
  assert.equal(normalizeDerpStunBindingResponse(mappedResponse), true)
  assert.deepEqual(mappedResponse.getAttributeValue('XOR-MAPPED-ADDRESS'), ['192.168.2.143', 43210])
  assert.equal(normalizeDerpStunBindingResponse(mappedResponse), false)
})

test('augmentDerpStunBindingRequest never mutates ICE connectivity checks, TURN requests, or STUN responses', () => {
  const integrityKey = Buffer.from('ice-remote-password-secret', 'utf8')

  // 1. Authenticated ICE connectivity check (already signed with MESSAGE-INTEGRITY + FINGERPRINT).
  const iceCheck = new Message(STUN_METHOD_BINDING, STUN_CLASS_REQUEST)
  iceCheck
    .setAttribute('USERNAME', 'remoteUfrag:localUfrag')
    .setAttribute('PRIORITY', 1853824767)
    .setAttribute('ICE-CONTROLLING', 123456789n)
    .setAttribute('USE-CANDIDATE', null)
    .addIntegrity(integrityKey)
    .addFingerprint()
  const signedBytes = Buffer.from(iceCheck.bytes)

  assert.equal(isUnauthenticatedStunBindingRequest(iceCheck), false)
  assert.equal(isUnauthenticatedStunBindingRequest(iceCheck, integrityKey), false)
  assert.equal(augmentDerpStunBindingRequest(iceCheck), false)
  assert.equal(augmentDerpStunBindingRequest(iceCheck, { integrityKey }), false)
  assert.deepEqual(iceCheck.bytes, signedBytes)
  assert.equal(iceCheck.attributesKeys.includes('SOFTWARE'), false)

  // Verify MESSAGE-INTEGRITY + FINGERPRINT are 100% intact.
  const verified = parseMessage(iceCheck.bytes, integrityKey)
  assert.ok(verified, 'ICE connectivity check MESSAGE-INTEGRITY must remain valid')
  assert.equal(verified.getAttributeValue('USERNAME'), 'remoteUfrag:localUfrag')

  // 2. Pre-signing ICE connectivity check (before addIntegrity runs, with USERNAME/integrityKey).
  const preSignCheck = new Message(STUN_METHOD_BINDING, STUN_CLASS_REQUEST)
  preSignCheck.setAttribute('USERNAME', 'remote:local')
  assert.equal(augmentDerpStunBindingRequest(preSignCheck), false)
  assert.equal(preSignCheck.attributesKeys.includes('SOFTWARE'), false)
  assert.equal(preSignCheck.attributesKeys.includes('FINGERPRINT'), false)

  const bareWithKey = new Message(STUN_METHOD_BINDING, STUN_CLASS_REQUEST)
  assert.equal(augmentDerpStunBindingRequest(bareWithKey, { integrityKey }), false)
  assert.equal(bareWithKey.attributesKeys.length, 0)

  // 3. TURN requests (ALLOCATE=0x0003, REFRESH=0x0004, SEND=0x0006, CREATE_PERMISSION=0x0008, CHANNEL_BIND=0x0009).
  for (const method of [0x0003, 0x0004, 0x0006, 0x0008, 0x0009]) {
    const turnReq = new Message(method, STUN_CLASS_REQUEST)
    assert.equal(augmentDerpStunBindingRequest(turnReq), false)
    assert.equal(turnReq.attributesKeys.length, 0)
  }

  // 4. STUN Binding Responses (0x0100), Errors (0x0110), and Indications (0x0010).
  for (const msgClass of [0x0100, 0x0110, 0x0010]) {
    const nonRequest = new Message(STUN_METHOD_BINDING, msgClass)
    assert.equal(augmentDerpStunBindingRequest(nonRequest), false)
    assert.equal(nonRequest.attributesKeys.length, 0)
  }
})

test('installDerpStunCompat is idempotent, restorable, and preserves authenticated StunProtocol transactions', async () => {
  uninstallDerpStunCompat()
  const originalRequest = StunProtocol.prototype.request
  assert.equal(isDerpStunCompatInstalled(), false)

  installDerpStunCompat()
  assert.equal(isDerpStunCompatInstalled(), true)
  const wrappedOnce = StunProtocol.prototype.request
  assert.notEqual(wrappedOnce, originalRequest)

  // Second install must not double-wrap.
  installDerpStunCompat()
  assert.equal(StunProtocol.prototype.request, wrappedOnce)

  // Verify wire packets over a real StunProtocol socket.
  const stun = await startLocalStunServer({ requireDerpAttrs: false })
  const protocol = new StunProtocol()
  try {
    await protocol.connectionMade(true, undefined, { udp4: '127.0.0.1' })

    // A) Unauthenticated Binding Request -> augmented with SOFTWARE="tailnode" + FINGERPRINT.
    const req1 = new Message(STUN_METHOD_BINDING, STUN_CLASS_REQUEST)
    await protocol.request(req1, ['127.0.0.1', stun.port])
    assert.ok(stun.received.length >= 1)
    const wire1 = stun.received[0].msg
    const parsed1 = parseMessage(wire1)
    assert.ok(parsed1)
    assert.equal(parsed1.getAttributeValue('SOFTWARE'), 'tailnode')
    assert.equal(verifyRfc5389Fingerprint(wire1), true)

    // B) Explicitly disabled context -> bare 20-byte Binding Request without SOFTWARE/FINGERPRINT.
    const beforeCount = stun.received.length
    const req2 = new Message(STUN_METHOD_BINDING, STUN_CLASS_REQUEST)
    await withDerpStunCompatDisabled(() => protocol.request(req2, ['127.0.0.1', stun.port]))
    assert.ok(stun.received.length > beforeCount)
    const wire2 = stun.received[beforeCount].msg
    assert.equal(wire2.length, 20)
    assert.equal(parseRawStunAttributes(wire2).length, 0)

    // C) Authenticated Binding Request (with integrityKey) -> SOFTWARE NOT added, MESSAGE-INTEGRITY valid.
    const authServer = dgram.createSocket('udp4')
    const authKey = Buffer.from('test-ice-password', 'utf8')
    const authCaptured = []
    authServer.on('message', (msg, rinfo) => {
      authCaptured.push(Buffer.from(msg))
      const verified = parseMessage(msg, authKey)
      if (!verified) return
      const resp = new Message(STUN_METHOD_BINDING, 0x0100, verified.transactionId)
      resp.setAttribute('XOR-MAPPED-ADDRESS', [rinfo.address, rinfo.port])
      resp.addIntegrity(authKey)
      resp.addFingerprint()
      authServer.send(resp.bytes, rinfo.port, rinfo.address)
    })
    await new Promise((resolve) => authServer.bind(0, '127.0.0.1', resolve))
    const authPort = authServer.address().port
    try {
      const checkReq = new Message(STUN_METHOD_BINDING, STUN_CLASS_REQUEST)
      checkReq
        .setAttribute('USERNAME', 'ufragB:ufragA')
        .setAttribute('PRIORITY', 1853824767)
        .setAttribute('ICE-CONTROLLING', 42n)
      const [authResp] = await protocol.request(checkReq, ['127.0.0.1', authPort], authKey)
      assert.ok(authResp)
      assert.ok(authCaptured.length >= 1)
      const verifiedWire = parseMessage(authCaptured[0], authKey)
      assert.ok(verifiedWire, 'authenticated STUN request must pass MESSAGE-INTEGRITY check')
      assert.equal(verifiedWire.attributesKeys.includes('SOFTWARE'), false)
    } finally {
      await new Promise((resolve) => authServer.close(resolve))
    }
  } finally {
    await protocol.close()
    await stun.close()
    uninstallDerpStunCompat()
  }

  assert.equal(isDerpStunCompatInstalled(), false)
  assert.equal(StunProtocol.prototype.request, originalRequest)
})

test('standard minimal RFC 5389 UDP STUN responder works with RTCPeerConnection srflx gathering', { timeout: 30_000 }, async () => {
  installDerpStunCompat()
  const stun = await startLocalStunServer({
    requireDerpAttrs: false,
    mappedIp: '203.0.113.77',
    mappedPort: 45678,
  })
  const pc = new RTCPeerConnection({
    iceServers: [{ urls: stun.url }],
    iceUseDefaultStunServer: false,
    iceUseIpv6: false,
    iceInterfaceAddresses: { udp4: '127.0.0.1' },
  })
  try {
    pc.createDataChannel('stun-probe')
    const offer = await pc.createOffer()
    await pc.setLocalDescription(offer)

    const deadline = Date.now() + 5_000
    let srflxLines = []
    while (Date.now() < deadline) {
      const sdp = pc.localDescription?.sdp ?? ''
      srflxLines = sdp.split('\r\n').filter((line) => line.includes(' typ srflx '))
      if (srflxLines.length > 0) break
      await new Promise((resolve) => setTimeout(resolve, 50))
    }

    assert.ok(srflxLines.length >= 1, `expected >= 1 srflx candidate from minimal RFC 5389 STUN server, got SDP:\n${pc.localDescription?.sdp}`)
    assert.ok(srflxLines.some((line) => line.includes('203.0.113.77 45678 typ srflx')), `unexpected srflx lines: ${srflxLines.join('; ')}`)

    // Confirm outbound STUN request carried SOFTWARE="tailnode" and valid FINGERPRINT.
    assert.ok(stun.received.length >= 1)
    const parsed = parseMessage(stun.received[0].msg)
    assert.ok(parsed)
    assert.equal(parsed.getAttributeValue('SOFTWARE'), 'tailnode')
    assert.equal(verifyRfc5389Fingerprint(stun.received[0].msg), true)
  } finally {
    await pc.close()
    await stun.close()
  }
})

test('DNWebRTCTransportProvider defaults derpStunCompat=true (passes strict derper-style STUN + P2P DataChannel) and honors derpStunCompat=false', { timeout: 60_000 }, async () => {
  const root = await mkdtemp(path.join(tmpdir(), 'devicenet-webrtc-stun-compat-'))
  const strictStun = await startLocalStunServer({
    requireDerpAttrs: true,
    mappedIp: '127.0.0.1',
  })

  const signalingA = new DNManualSignalingExchange()
  const signalingB = new DNManualSignalingExchange()
  const capturedSdps = []
  signalingA.onOutgoing((text) => {
    const parsed = JSON.parse(text)
    if (parsed.payload?.sdp) capturedSdps.push(parsed.payload.sdp)
    void signalingB.importMessage(text)
  })
  signalingB.onOutgoing((text) => {
    const parsed = JSON.parse(text)
    if (parsed.payload?.sdp) capturedSdps.push(parsed.payload.sdp)
    void signalingA.importMessage(text)
  })

  const a = await createWebRtcRuntime(root, 'a', signalingA, {
    iceServers: [{ urls: strictStun.url }],
  })
  const b = await createWebRtcRuntime(root, 'b', signalingB, {
    iceServers: [{ urls: strictStun.url }],
  })

  const disabledSignalingC = new DNManualSignalingExchange()
  const disabledSignalingD = new DNManualSignalingExchange()
  disabledSignalingC.onOutgoing((text) => { void disabledSignalingD.importMessage(text) })
  disabledSignalingD.onOutgoing((text) => { void disabledSignalingC.importMessage(text) })
  const bareStun = await startLocalStunServer({
    requireDerpAttrs: false,
    mappedIp: '127.0.0.1',
  })
  const c = await createWebRtcRuntime(root, 'c', disabledSignalingC, {
    iceServers: [{ urls: bareStun.url }],
    derpStunCompat: false,
  })
  const d = await createWebRtcRuntime(root, 'd', disabledSignalingD, {
    iceServers: [{ urls: bareStun.url }],
    derpStunCompat: false,
  })

  try {
    const describe = (network) => ({
      id: network.localIdentity.id,
      publicKey: network.localIdentity.publicKey,
      endpoints: network.getLocalEndpoints(),
    })

    // 1. Default derpStunCompat=true: strict derper-style STUN responds AND P2P DataChannel transfers cleanly.
    b.handle('/stun-compat/echo', async (channel) => {
      const payload = await channel.read()
      if (payload) await channel.write(payload)
      await channel.closeWrite()
    })
    a.addDevice(describe(b))
    b.addDevice(describe(a))

    const channel = await a.openChannel(b.localIdentity.id, '/stun-compat/echo', {
      transport: 'webrtc-a',
      group: 'default',
    })
    await channel.write(new TextEncoder().encode('derp-stun-ok'))
    await channel.closeWrite()
    const echoed = await channel.read()
    assert.equal(new TextDecoder().decode(echoed), 'derp-stun-ok')
    await channel.close()

    assert.ok(strictStun.received.length >= 1, 'strict STUN server should have received Binding Requests')
    for (const { msg } of strictStun.received) {
      const parsed = parseMessage(msg)
      assert.ok(parsed)
      assert.equal(parsed.getAttributeValue('SOFTWARE'), 'tailnode')
      assert.equal(verifyRfc5389Fingerprint(msg), true)
    }
    const srflxLines = capturedSdps.flatMap((sdp) => sdp.split('\r\n').filter((line) => line.includes(' typ srflx ')))
    assert.ok(srflxLines.length >= 1, 'expected >= 1 srflx candidate in negotiated SDP from strict STUN server')

    // 2. derpStunCompat=false: even though A/B enabled global compat in this process,
    // C/D send bare 20-byte STUN Binding Requests without SOFTWARE or FINGERPRINT.
    d.handle('/stun-bare/echo', async (ch) => {
      const payload = await ch.read()
      if (payload) await ch.write(payload)
      await ch.closeWrite()
    })
    c.addDevice(describe(d))
    d.addDevice(describe(c))

    const chBare = await c.openChannel(d.localIdentity.id, '/stun-bare/echo', {
      transport: 'webrtc-c',
      group: 'default',
    })
    await chBare.write(new TextEncoder().encode('bare-ok'))
    await chBare.closeWrite()
    const echoedBare = await chBare.read()
    assert.equal(new TextDecoder().decode(echoedBare), 'bare-ok')
    await chBare.close()

    assert.ok(bareStun.received.length >= 1, 'bare STUN server should have received Binding Requests from C/D')
    for (const { msg } of bareStun.received) {
      assert.equal(msg.length, 20, `derpStunCompat=false should send bare 20-byte STUN request, got ${msg.length} bytes`)
      assert.equal(parseRawStunAttributes(msg).length, 0)
    }
  } finally {
    await Promise.allSettled([a.stop(), b.stop(), c.stop(), d.stop(), strictStun.close(), bareStun.close()])
    await rm(root, { recursive: true, force: true })
  }
})

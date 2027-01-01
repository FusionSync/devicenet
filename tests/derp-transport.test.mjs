import assert from 'node:assert/strict'
import { createHash, randomBytes } from 'node:crypto'
import http from 'node:http'
import test from 'node:test'
import { x25519 } from '@noble/curves/ed25519.js'
import {
  createDeviceNetwork,
  DNDerpTransportProvider,
  formatDerpEndpointUrl,
  parseDerpEndpointAddress,
} from '../dist/index.js'
import {
  DNManualDiscoveryProvider,
  DNTcpTransportProvider,
  DNWebRTCTransportProvider,
  DERP_MAGIC,
  DERP_MAX_PACKET_SIZE,
  DERP_PROTOCOL_VERSION,
  DerpFrameParser,
  DerpFrameType,
  DerpPeerGoneReason,
  decodeDerpFrame,
  decodeServerInfoPayload,
  decodeServerKeyPayload,
  encodeClientInfoFrame,
  encodeDerpFrame,
  encodeKeepAliveFrame,
  encodeNotePreferredFrame,
  encodePingFrame,
  encodePongFrame,
  encodeSendPacketFrame,
  naclBoxOpen,
  naclBoxSeal,
  normalizeDerpUrl,
} from '../dist/builtins/index.js'
import { DNManualSignalingExchange } from '../dist/utilities/index.js'

/**
 * Spec-faithful in-process Tailscale DERP v2 mock server for deterministic unit tests.
 * Supports tampering injection, packet drop injection, PeerGone emission, and forced disconnects.
 */
class MockDerpServer {
  constructor() {
    this.keyPair = x25519.keygen(randomBytes(32))
    this.clients = new Map() // pubKeyHex -> { socket, pubKey, preferred }
    this.sockets = new Set()
    this.upgradeCount = 0
    this.onBeforeForward = null // (srcHex, dstHex, packet) => packet | null (null = drop)
    this.server = http.createServer((_req, res) => {
      res.writeHead(426, { 'Content-Type': 'text/plain' })
      res.end('DERP requires connection upgrade')
    })
    this.server.on('upgrade', (req, socket, head) => {
      this.handleUpgrade(req, socket, head)
    })
  }

  async start(port = 0) {
    await new Promise((resolve) => this.server.listen(port, '127.0.0.1', resolve))
    const addr = this.server.address()
    this.port = addr.port
    this.url = `http://127.0.0.1:${this.port}/derp`
    return this.url
  }

  async stop() {
    this.dropAllClients()
    await new Promise((resolve) => this.server.close(resolve))
  }

  dropAllClients() {
    for (const sock of [...this.sockets]) {
      sock.destroy()
    }
    this.sockets.clear()
    this.clients.clear()
  }

  sendPeerGone(targetHex, goneHex, reason = DerpPeerGoneReason.Disconnected) {
    const target = this.clients.get(targetHex)
    if (!target) return
    const payload = Buffer.concat([Buffer.from(goneHex, 'hex'), Buffer.from([reason])])
    target.socket.write(encodeDerpFrame(DerpFrameType.PeerGone, payload))
  }

  sendPing(targetHex, data8) {
    const target = this.clients.get(targetHex)
    if (!target) return
    target.socket.write(encodePingFrame(data8))
  }

  handleUpgrade(req, socket, head) {
    const upgradeHeader = String(req.headers.upgrade ?? '').toLowerCase()
    if (upgradeHeader !== 'derp' && upgradeHeader !== 'websocket') {
      socket.write('HTTP/1.1 426 Upgrade Required\r\n\r\n')
      socket.destroy()
      return
    }
    this.upgradeCount += 1
    this.sockets.add(socket)
    const serverPubHex = Buffer.from(this.keyPair.publicKey).toString('hex')
    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\n'
      + 'Upgrade: DERP\r\n'
      + 'Connection: Upgrade\r\n'
      + `Derp-Version: ${DERP_PROTOCOL_VERSION}\r\n`
      + `Derp-Public-Key: ${serverPubHex}\r\n\r\n`,
    )
    // Send FrameServerKey
    const serverKeyPayload = Buffer.concat([Buffer.from(DERP_MAGIC), Buffer.from(this.keyPair.publicKey)])
    socket.write(encodeDerpFrame(DerpFrameType.ServerKey, serverKeyPayload))

    const parser = new DerpFrameParser()
    let clientPubKey = null
    let clientPubHex = null

    const cleanup = () => {
      this.sockets.delete(socket)
      if (clientPubHex && this.clients.get(clientPubHex)?.socket === socket) {
        this.clients.delete(clientPubHex)
        for (const peer of this.clients.values()) {
          const payload = Buffer.concat([Buffer.from(clientPubHex, 'hex'), Buffer.from([DerpPeerGoneReason.Disconnected])])
          peer.socket.write(encodeDerpFrame(DerpFrameType.PeerGone, payload))
        }
      }
    }

    const onData = (chunk) => {
      let frames
      try {
        frames = parser.push(chunk)
      } catch {
        socket.destroy()
        return
      }
      for (const raw of frames) {
        if (!clientPubKey) {
          if (raw.type !== DerpFrameType.ClientInfo || raw.payload.byteLength <= 56) {
            socket.destroy()
            return
          }
          clientPubKey = Uint8Array.from(raw.payload.subarray(0, 32))
          clientPubHex = Buffer.from(clientPubKey).toString('hex')
          const nonce = raw.payload.subarray(32, 56)
          const boxed = raw.payload.subarray(56)
          let info
          try {
            const plain = naclBoxOpen(boxed, nonce, clientPubKey, this.keyPair.secretKey)
            info = JSON.parse(Buffer.from(plain).toString('utf8'))
          } catch {
            socket.destroy()
            return
          }
          if (info.version !== 2) {
            socket.destroy()
            return
          }
          this.clients.set(clientPubHex, { socket, pubKey: clientPubKey, preferred: false })

          // Reply with FrameServerInfo
          const respNonce = randomBytes(24)
          const respPlain = Buffer.from(JSON.stringify({ version: 2 }), 'utf8')
          const respBoxed = naclBoxSeal(respPlain, respNonce, clientPubKey, this.keyPair.secretKey)
          socket.write(encodeDerpFrame(DerpFrameType.ServerInfo, Buffer.concat([respNonce, respBoxed])))
          continue
        }

        if (raw.type === DerpFrameType.NotePreferred) {
          const entry = this.clients.get(clientPubHex)
          if (entry && raw.payload.byteLength >= 1) entry.preferred = raw.payload[0] === 1
        } else if (raw.type === DerpFrameType.Ping && raw.payload.byteLength === 8) {
          socket.write(encodePongFrame(raw.payload))
        } else if (raw.type === DerpFrameType.SendPacket && raw.payload.byteLength >= 32) {
          const dstHex = Buffer.from(raw.payload.subarray(0, 32)).toString('hex')
          let pkt = Uint8Array.from(raw.payload.subarray(32))
          const dst = this.clients.get(dstHex)
          if (!dst) {
            const payload = Buffer.concat([Buffer.from(dstHex, 'hex'), Buffer.from([DerpPeerGoneReason.NotHere])])
            socket.write(encodeDerpFrame(DerpFrameType.PeerGone, payload))
            continue
          }
          if (this.onBeforeForward) {
            const maybe = this.onBeforeForward(clientPubHex, dstHex, pkt)
            if (maybe === null) continue
            pkt = maybe
          }
          const outPayload = Buffer.concat([Buffer.from(clientPubKey), Buffer.from(pkt)])
          dst.socket.write(encodeDerpFrame(DerpFrameType.RecvPacket, outPayload))
        }
      }
    }

    socket.on('data', onData)
    socket.once('close', cleanup)
    socket.once('error', cleanup)
    if (head && head.byteLength > 0) onData(head)
  }
}

function createMemoryRuntime({ groups, limits, trustAllow = true, reconnect } = {}) {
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
    ...(groups ? { groups } : {}),
    ...(limits ? { limits } : {}),
    ...(reconnect ? { reconnect } : {}),
  })
  runtime.registerDiscovery(discovery)
  runtime.registerTrust({
    name: 'test-trust',
    authorize: () => (trustAllow ? { kind: 'allow' } : { kind: 'deny', reason: 'policy denied' }),
  })
  return runtime
}

async function readAll(channel) {
  const chunks = []
  for (;;) {
    const chunk = await channel.read()
    if (chunk === null) break
    chunks.push(Buffer.from(chunk))
  }
  return Buffer.concat(chunks)
}

async function readOnceText(channel, timeoutMs = 5_000) {
  const timer = setTimeout(() => channel.abort(new Error('read timed out')), timeoutMs)
  try {
    const chunk = await channel.read()
    assert.ok(chunk !== null, 'expected chunk before EOF')
    return Buffer.from(chunk).toString('utf8')
  } finally {
    clearTimeout(timer)
  }
}

test('DERP v2 wire framing, NaCl box handshake, and URL/address normalization', () => {
  const serverKeys = x25519.keygen(randomBytes(32))
  const clientKeys = x25519.keygen(randomBytes(32))

  // ServerKey round-trip
  const serverKeyFrame = encodeDerpFrame(
    DerpFrameType.ServerKey,
    Buffer.concat([Buffer.from(DERP_MAGIC), Buffer.from(serverKeys.publicKey), Buffer.from([0xaa, 0xbb])]),
  )
  const parser = new DerpFrameParser()
  // Feed byte-by-byte to test incremental streaming assembly
  const parsed = []
  for (let i = 0; i < serverKeyFrame.length; i++) {
    parsed.push(...parser.push(serverKeyFrame.subarray(i, i + 1)))
  }
  assert.equal(parsed.length, 1)
  assert.equal(parsed[0].type, DerpFrameType.ServerKey)
  assert.deepEqual(decodeServerKeyPayload(parsed[0].payload), serverKeys.publicKey)

  // ClientInfo + ServerInfo NaCl box round-trip
  const clientInfoWire = encodeClientInfoFrame(
    clientKeys.publicKey,
    serverKeys.publicKey,
    clientKeys.secretKey,
    { version: 2, canAckPings: true },
  )
  const clientFrames = parser.push(clientInfoWire)
  assert.equal(clientFrames.length, 1)
  assert.equal(clientFrames[0].type, DerpFrameType.ClientInfo)
  const ciPayload = clientFrames[0].payload
  const ciPub = ciPayload.subarray(0, 32)
  const ciNonce = ciPayload.subarray(32, 56)
  const ciBox = ciPayload.subarray(56)
  assert.deepEqual(ciPub, clientKeys.publicKey)
  const decryptedCi = JSON.parse(Buffer.from(naclBoxOpen(ciBox, ciNonce, ciPub, serverKeys.secretKey)).toString('utf8'))
  assert.equal(decryptedCi.version, 2)
  assert.equal(decryptedCi.canAckPings, true)

  const siNonce = randomBytes(24)
  const siBox = naclBoxSeal(Buffer.from(JSON.stringify({ version: 2 })), siNonce, clientKeys.publicKey, serverKeys.secretKey)
  const serverInfo = decodeServerInfoPayload(Buffer.concat([siNonce, siBox]), serverKeys.publicKey, clientKeys.secretKey)
  assert.equal(serverInfo.version, 2)

  // Tampered NaCl box must fail
  const tamperedBox = Buffer.from(siBox)
  tamperedBox[0] ^= 0xff
  assert.throws(() => decodeServerInfoPayload(Buffer.concat([siNonce, tamperedBox]), serverKeys.publicKey, clientKeys.secretKey), {
    code: 'FRAME_INVALID',
  })

  // All core DERP frame decoders
  const dstKey = randomBytes(32)
  const pkt = Buffer.from('hello-derp')
  const sendWire = encodeSendPacketFrame(dstKey, pkt)
  assert.equal(sendWire[0], DerpFrameType.SendPacket)

  // Reject oversized packet > 64 KiB
  assert.throws(() => encodeSendPacketFrame(dstKey, Buffer.alloc(DERP_MAX_PACKET_SIZE + 1)), {
    code: 'MESSAGE_TOO_LARGE',
  })

  const framesBundle = Buffer.concat([
    encodeDerpFrame(DerpFrameType.RecvPacket, Buffer.concat([dstKey, pkt])),
    encodeKeepAliveFrame(),
    encodeNotePreferredFrame(true),
    encodeDerpFrame(DerpFrameType.PeerGone, Buffer.concat([dstKey, Buffer.from([DerpPeerGoneReason.NotHere])])),
    encodeDerpFrame(DerpFrameType.PeerPresent, dstKey),
    encodePingFrame(Buffer.from('12345678')),
    encodePongFrame(Buffer.from('87654321')),
    encodeDerpFrame(DerpFrameType.Health, Buffer.from('duplicate connection')),
    encodeDerpFrame(DerpFrameType.Restarting, Buffer.from([0, 0, 0x03, 0xe8, 0, 0, 0x13, 0x88])),
  ])
  const decodedList = parser.push(framesBundle).map(decodeDerpFrame)
  assert.equal(decodedList[0].kind, 'recv-packet')
  assert.deepEqual(Buffer.from(decodedList[0].packet), pkt)
  assert.equal(decodedList[1].kind, 'keep-alive')
  assert.equal(decodedList[2].kind, 'unknown') // NotePreferred is client->server
  assert.equal(decodedList[3].kind, 'peer-gone')
  assert.equal(decodedList[3].reason, DerpPeerGoneReason.NotHere)
  assert.equal(decodedList[4].kind, 'peer-present')
  assert.equal(decodedList[5].kind, 'ping')
  assert.equal(decodedList[6].kind, 'pong')
  assert.equal(decodedList[7].kind, 'health')
  assert.equal(decodedList[7].problem, 'duplicate connection')
  assert.equal(decodedList[8].kind, 'restarting')
  assert.equal(decodedList[8].reconnectInMs, 1000)
  assert.equal(decodedList[8].tryForMs, 5000)

  // URL normalization & address parsing
  const n1 = normalizeDerpUrl('http://10.0.0.1/derp/')
  const n2 = normalizeDerpUrl('ws://10.0.0.1:80/derp')
  assert.equal(n1.canonicalUrl, 'http://10.0.0.1/derp')
  assert.equal(n2.canonicalUrl, 'http://10.0.0.1/derp')
  assert.equal(n1.originalUrl, 'http://10.0.0.1/derp/')
  assert.equal(normalizeDerpUrl('https://10.0.0.2:443').canonicalUrl, 'https://10.0.0.2/derp')

  const keyHex = Buffer.from(clientKeys.publicKey).toString('hex')
  const formatted = formatDerpEndpointUrl('http://10.0.0.1/derp', keyHex)
  assert.equal(formatted, `derp://http://10.0.0.1/derp?key=${keyHex}`)
  assert.deepEqual(parseDerpEndpointAddress(formatted), { url: 'http://10.0.0.1/derp', nodeKey: keyHex })
  assert.deepEqual(parseDerpEndpointAddress({ url: 'http://10.0.0.1/derp', nodeKey: keyHex }), {
    url: 'http://10.0.0.1/derp',
    nodeKey: keyHex,
  })
})

test('DNDerpTransportProvider handles large (>2 MiB) transfer with packet loss recovery and concurrent channels', async () => {
  const derpServer = new MockDerpServer()
  const derpUrl = await derpServer.start()

  // Drop every 17th data packet to prove ARQ retransmission & exact ordered reassembly!
  let forwarded = 0
  let dropped = 0
  derpServer.onBeforeForward = (_src, _dst, pkt) => {
    forwarded += 1
    if (pkt.byteLength > 25 && pkt[4] === 0x03 && forwarded % 17 === 0) {
      dropped += 1
      return null
    }
    return pkt
  }

  const a = createMemoryRuntime()
  const b = createMemoryRuntime()
  const derpA = new DNDerpTransportProvider({ derpUrls: [derpUrl] })
  const derpB = new DNDerpTransportProvider({ derpUrls: [derpUrl] })
  a.registerTransport(derpA)
  b.registerTransport(derpB)

  b.handle('/test/sha256/1', async (ch) => {
    const data = await readAll(ch)
    const digest = createHash('sha256').update(data).digest('hex')
    await ch.write(Buffer.from(`${data.byteLength}:${digest}`, 'utf8'))
    await ch.closeWrite()
    await ch.close()
  })

  b.handle('/test/echo/1', async (ch) => {
    for (;;) {
      const chunk = await ch.read()
      if (chunk === null) break
      await ch.write(Buffer.concat([Buffer.from('echo:'), Buffer.from(chunk)]))
    }
    await ch.closeWrite()
    await ch.close()
  })

  await a.start()
  await b.start()
  try {
    await Promise.all([derpA.waitReady(5_000), derpB.waitReady(5_000)])
    assert.equal(derpA.getLocalAddresses().length, 1)
    assert.equal(derpA.getLocalAddresses()[0].url, derpUrl)

    a.addDevice({ id: b.localIdentity.id, publicKey: b.localIdentity.publicKey, endpoints: b.getLocalEndpoints() })
    b.addDevice({ id: a.localIdentity.id, publicKey: a.localIdentity.publicKey, endpoints: a.getLocalEndpoints() })

    const connInfo = await a.connect(b.localIdentity.id)
    assert.equal(connInfo.path?.kind, 'relay')
    assert.equal(connInfo.path?.route, 'derp')
    assert.equal(connInfo.path?.mechanism, 'derp')
    assert.equal(connInfo.path?.relayUrl, derpUrl)

    // Transfer > 2 MiB binary payload concurrently alongside an interactive echo channel!
    const payloadSize = 2 * 1024 * 1024 + 65_537
    const payload = randomBytes(payloadSize)
    const expectedHash = createHash('sha256').update(payload).digest('hex')

    const [bulkCh, echoCh] = await Promise.all([
      a.openChannel(b.localIdentity.id, '/test/sha256/1', { connection: 'shared' }),
      a.openChannel(b.localIdentity.id, '/test/echo/1', { connection: 'shared' }),
    ])
    assert.equal(bulkCh.connectionId, echoCh.connectionId, 'both channels must multiplex over same DERP connection')

    const bulkTask = (async () => {
      // Write in 128 KiB chunks (exceeding 64 KiB DERP MaxPacketSize)
      for (let off = 0; off < payload.byteLength; off += 128 * 1024) {
        await bulkCh.write(payload.subarray(off, Math.min(payload.byteLength, off + 128 * 1024)))
      }
      await bulkCh.closeWrite()
      const resp = (await readAll(bulkCh)).toString('utf8')
      await bulkCh.close()
      return resp
    })()

    const echoTask = (async () => {
      for (let i = 0; i < 5; i++) {
        await echoCh.write(Buffer.from(`msg-${i}`, 'utf8'))
        assert.equal(await readOnceText(echoCh), `echo:msg-${i}`)
      }
      await echoCh.closeWrite()
      assert.equal(await echoCh.read(), null)
      await echoCh.close()
    })()

    const [bulkResp] = await Promise.all([bulkTask, echoTask])
    assert.equal(bulkResp, `${payloadSize}:${expectedHash}`)
    assert.ok(dropped > 0, `expected simulated packet drops to exercise ARQ (dropped=${dropped})`)
  } finally {
    await a.stop()
    await b.stop()
    await derpServer.stop()
  }
})

test('DNDerpTransportProvider rejects tampered E2E encrypted payloads immediately', async () => {
  const derpServer = new MockDerpServer()
  const derpUrl = await derpServer.start()

  const a = createMemoryRuntime()
  const b = createMemoryRuntime()
  const derpA = new DNDerpTransportProvider({ derpUrls: [derpUrl] })
  const derpB = new DNDerpTransportProvider({ derpUrls: [derpUrl] })
  a.registerTransport(derpA)
  b.registerTransport(derpB)

  let receivedTamperedBytes = 0
  b.handle('/test/secret/1', async (ch) => {
    try {
      for (;;) {
        const chunk = await ch.read()
        if (chunk === null) break
        receivedTamperedBytes += chunk.byteLength
      }
    } catch {
      // Expected abort
    }
  })

  await a.start()
  await b.start()
  try {
    await Promise.all([derpA.waitReady(5_000), derpB.waitReady(5_000)])
    a.addDevice({ id: b.localIdentity.id, publicKey: b.localIdentity.publicKey, endpoints: b.getLocalEndpoints() })

    const ch = await a.openChannel(b.localIdentity.id, '/test/secret/1')

    // Inject 1-bit flip in the next encrypted DATA packet forwarded by the untrusted relay!
    let tampered = false
    derpServer.onBeforeForward = (_src, _dst, pkt) => {
      if (!tampered && pkt.byteLength > 30 && pkt[4] === 0x03) {
        tampered = true
        const copy = Uint8Array.from(pkt)
        copy[copy.byteLength - 1] ^= 0x01
        return copy
      }
      return pkt
    }

    const closedEvents = []
    b.subscribe((ev) => {
      if (ev.type === 'connection-closed') closedEvents.push(ev)
    })

    await ch.write(Buffer.from('top-secret-payload', 'utf8'))

    const deadline = Date.now() + 3_000
    while (Date.now() < deadline && closedEvents.length === 0) {
      await new Promise((r) => setTimeout(r, 25))
    }
    assert.equal(tampered, true)
    assert.ok(closedEvents.length >= 1, 'tampered packet must abort connection on receiver')
    assert.equal(closedEvents[0].reason.kind, 'aborted')
    assert.equal(closedEvents[0].reason.error.code, 'FRAME_INVALID')
    assert.equal(receivedTamperedBytes, 0, 'tampered plaintext must never reach application channel')
  } finally {
    await a.stop()
    await b.stop()
    await derpServer.stop()
  }
})

test('DNDerpTransportProvider handles FramePeerGone (fast-fail dial + active close) and automatic reconnect', async () => {
  const derpServer = new MockDerpServer()
  const derpUrl = await derpServer.start()

  const a = createMemoryRuntime()
  const b = createMemoryRuntime()
  const derpA = new DNDerpTransportProvider({
    derpUrls: [derpUrl],
    reconnectInitialDelayMs: 80,
    reconnectMaxDelayMs: 250,
  })
  const derpB = new DNDerpTransportProvider({
    derpUrls: [derpUrl],
    reconnectInitialDelayMs: 80,
    reconnectMaxDelayMs: 250,
  })
  a.registerTransport(derpA)
  b.registerTransport(derpB)

  b.handle('/test/ping/1', async (ch) => {
    const chunk = await ch.read()
    if (chunk) await ch.write(chunk)
    await ch.closeWrite()
    await ch.close()
  })

  await a.start()
  await b.start()
  try {
    await Promise.all([derpA.waitReady(5_000), derpB.waitReady(5_000)])

    // 1. Fast-fail active dial to an offline DERP node key via FramePeerGone (NotHere)
    const ghostKey = Buffer.from(x25519.keygen(randomBytes(32)).publicKey).toString('hex')
    const ghostPubKey = randomBytes(32)
    const ghostId = createHash('sha256').update(ghostPubKey).digest('hex')
    a.addDevice({
      id: ghostId,
      publicKey: ghostPubKey,
      endpoints: [{ transport: 'derp', address: { url: derpUrl, nodeKey: ghostKey } }],
    })
    const dialStart = Date.now()
    await assert.rejects(
      a.connect(ghostId, { timeoutMs: 8_000 }),
      { code: 'CONNECTION_FAILED' },
    )
    const dialElapsed = Date.now() - dialStart
    assert.ok(dialElapsed < 2_000, `FramePeerGone must fast-fail dial quickly (took ${dialElapsed}ms)`)

    // 2. Active connection closes cleanly on FramePeerGone without hanging
    a.addDevice({ id: b.localIdentity.id, publicKey: b.localIdentity.publicKey, endpoints: b.getLocalEndpoints() })
    const conn = await a.connect(b.localIdentity.id)
    const closedPromise = new Promise((resolve) => {
      const off = a.subscribe((ev) => {
        if (ev.type === 'connection-closed' && ev.connection.id === conn.id) {
          off()
          resolve(ev)
        }
      })
    })
    derpServer.sendPeerGone(derpA.getLocalNodeKey(), derpB.getLocalNodeKey(), DerpPeerGoneReason.Disconnected)
    const closeEv = await closedPromise
    assert.equal(closeEv.reason.kind, 'aborted')
    assert.equal(closeEv.reason.error.code, 'CONNECTION_LOST')

    // 3. Server drops all sockets -> DERP clients automatically reconnect & pass traffic again
    const upgradesBefore = derpServer.upgradeCount
    derpServer.dropAllClients()
    const deadline = Date.now() + 5_000
    while (Date.now() < deadline && (!derpA.isConnected() || !derpB.isConnected() || derpServer.upgradeCount < upgradesBefore + 2)) {
      await new Promise((r) => setTimeout(r, 40))
    }
    assert.equal(derpA.isConnected(), true, 'derpA must automatically reconnect')
    assert.equal(derpB.isConnected(), true, 'derpB must automatically reconnect')

    const ch = await a.openChannel(b.localIdentity.id, '/test/ping/1')
    await ch.write(Buffer.from('after-reconnect', 'utf8'))
    assert.equal(await readOnceText(ch), 'after-reconnect')
    await ch.close()
  } finally {
    await a.stop()
    await b.stop()
    await derpServer.stop()
  }
})

test('DNDerpTransportProvider supports dynamic setDerpUrls, multi-DERP failover, priority fallback (lan-tcp -> webrtc -> derp), and Make-Before-Break upgrade to lan-tcp', async () => {
  const derpServer = new MockDerpServer()
  const derpUrl = await derpServer.start()
  const deadDerpUrl = 'http://127.0.0.1:1/derp'

  const a = createMemoryRuntime({
    default: { transportOrder: ['lan-tcp', 'webrtc', 'derp'] },
  })
  const b = createMemoryRuntime({
    default: { transportOrder: ['lan-tcp', 'webrtc', 'derp'] },
  })

  const tcpA = new DNTcpTransportProvider({
    name: 'lan-tcp',
    type: 'lan-tcp',
    listen: { host: '127.0.0.1', port: 0 },
    advertiseHosts: ['127.0.0.1'],
    capabilities: { multiplex: true, dedicated: false },
    maxPending: 16,
    dialTimeoutMs: 1_500,
    closeTimeoutMs: 2_000,
    allowDial: () => true,
  })
  const tcpB = new DNTcpTransportProvider({
    name: 'lan-tcp',
    type: 'lan-tcp',
    listen: { host: '127.0.0.1', port: 0 },
    advertiseHosts: ['127.0.0.1'],
    capabilities: { multiplex: true, dedicated: false },
    maxPending: 16,
    dialTimeoutMs: 1_500,
    closeTimeoutMs: 2_000,
    allowDial: () => true,
  })
  const signalingA = new DNManualSignalingExchange()
  signalingA.onOutgoing(() => {}) // Sink offers so WebRTC times out cleanly (transient) and falls back to DERP
  const webrtcA = new DNWebRTCTransportProvider({
    name: 'webrtc',
    type: 'webrtc',
    signaling: signalingA,
    dialTimeoutMs: 400,
  })
  // Start with empty derpUrls to verify dynamic setDerpUrls() + setAllowedRelays()
  const derpA = new DNDerpTransportProvider({
    name: 'derp',
    type: 'derp',
    derpUrls: [],
    connectTimeoutMs: 800,
    dialTimeoutMs: 5_000,
  })
  const derpB = new DNDerpTransportProvider({
    name: 'derp',
    type: 'derp',
    derpUrls: [derpUrl],
    connectTimeoutMs: 800,
    dialTimeoutMs: 5_000,
  })

  a.registerTransport(tcpA)
  a.registerTransport(webrtcA)
  a.registerTransport(derpA)
  b.registerTransport(tcpB)
  b.registerTransport(derpB)

  b.handle('/test/echo/1', async (ch) => {
    try {
      for (;;) {
        const chunk = await ch.read()
        if (chunk === null) break
        await ch.write(Buffer.from(`echo:${Buffer.from(chunk).toString('utf8')}`, 'utf8'))
      }
    } finally {
      await ch.close().catch(() => {})
    }
  })

  await a.start()
  await b.start()
  try {
    await derpB.waitReady(5_000)
    assert.equal(derpA.getLocalAddresses().length, 0)

    // Hot-update DERP URLs with dead primary + healthy secondary to test multi-server failover!
    await derpA.setDerpUrls([deadDerpUrl, derpUrl])
    await derpA.waitReady(5_000)
    assert.deepEqual(derpA.getDerpUrls(), [deadDerpUrl, derpUrl])

    const bEndpoints = b.getLocalEndpoints()
    const bTcpEndpoints = bEndpoints.filter((e) => e.transport === 'lan-tcp')
    const bDerpEndpoints = bEndpoints.filter((e) => e.transport === 'derp')
    assert.equal(bTcpEndpoints.length, 1)
    assert.equal(bDerpEndpoints.length, 1)

    // Advertise unreachable LAN-TCP + unreachable WebRTC + dead DERP + live DERP -> must fall back cleanly to live DERP!
    a.addDevice({
      id: b.localIdentity.id,
      publicKey: b.localIdentity.publicKey,
      endpoints: [
        { transport: 'lan-tcp', address: { host: '127.0.0.1', port: 1 } },
        { transport: 'webrtc', address: { signaling: 'manual', peerRef: b.localIdentity.id } },
        { transport: 'derp', address: { url: deadDerpUrl, nodeKey: derpB.getLocalNodeKey() } },
        ...bDerpEndpoints,
      ],
    })

    const derpConn = await a.connect(b.localIdentity.id, { group: 'default', timeoutMs: 10_000 })
    assert.equal(derpConn.transport, 'derp')
    assert.equal(derpConn.path?.kind, 'relay')
    assert.equal(derpConn.path?.route, 'derp')
    assert.equal(derpConn.path?.relayUrl, derpUrl)

    // Open an active long-lived stream over DERP
    const chDerp = await a.openChannel(b.localIdentity.id, '/test/echo/1', { group: 'default', connection: 'shared' })
    assert.equal(chDerp.connectionId, derpConn.id)
    await chDerp.write(Buffer.from('via-derp', 'utf8'))
    assert.equal(await readOnceText(chDerp), 'echo:via-derp')

    // Now advertise real LAN-TCP endpoint and perform Make-Before-Break upgradeConnection() WITHOUT specifying transportOrder!
    a.addDevice({
      id: b.localIdentity.id,
      publicKey: b.localIdentity.publicKey,
      endpoints: [...bTcpEndpoints, ...bDerpEndpoints],
    })

    const upgraded = await a.upgradeConnection(b.localIdentity.id, { group: 'default' })
    assert.equal(upgraded.upgraded, true)
    assert.equal(upgraded.reason, 'upgraded')
    assert.equal(upgraded.previousConnectionId, derpConn.id)
    assert.equal(upgraded.connection?.path?.kind, 'direct')
    assert.equal(upgraded.connection?.path?.route, 'lan_tcp')

    // New channel uses direct LAN-TCP; existing DERP channel remains uninterrupted!
    const chDirect = await a.openChannel(b.localIdentity.id, '/test/echo/1', { group: 'default', connection: 'shared' })
    assert.equal(chDirect.connectionId, upgraded.connection.id)
    await chDirect.write(Buffer.from('via-lan-tcp', 'utf8'))
    assert.equal(await readOnceText(chDirect), 'echo:via-lan-tcp')

    await chDerp.write(Buffer.from('derp-still-alive', 'utf8'))
    assert.equal(await readOnceText(chDerp), 'echo:derp-still-alive')

    await chDerp.close()
    await chDirect.close()
  } finally {
    await a.stop()
    await b.stop()
    await derpServer.stop()
  }
})

test('DNDerpTransportProvider enforces remote trust denial, dedicated channels, and setAllowedRelays/updateConfig', async () => {
  const derpServer = new MockDerpServer()
  const derpUrl = await derpServer.start()

  const a = createMemoryRuntime({ trustAllow: true })
  const bDenied = createMemoryRuntime({ trustAllow: false })
  const bAllowed = createMemoryRuntime({ trustAllow: true })

  const derpA = new DNDerpTransportProvider({ derpUrls: [] })
  const derpDenied = new DNDerpTransportProvider({ derpUrls: [derpUrl] })
  const derpAllowed = new DNDerpTransportProvider({ derpUrls: [derpUrl] })

  a.registerTransport(derpA)
  bDenied.registerTransport(derpDenied)
  bAllowed.registerTransport(derpAllowed)

  bAllowed.handle('/test/dedicated/1', async (ch) => {
    const data = await readAll(ch)
    await ch.write(Buffer.concat([Buffer.from('ded:'), data]))
    await ch.closeWrite()
    await ch.close()
  })

  await a.start()
  await bDenied.start()
  await bAllowed.start()
  try {
    await derpA.setAllowedRelays([derpUrl])
    await derpA.updateConfig({ dialTimeoutMs: 6_000 })
    await Promise.all([derpA.waitReady(5_000), derpDenied.waitReady(5_000), derpAllowed.waitReady(5_000)])

    a.addDevice({ id: bDenied.localIdentity.id, publicKey: bDenied.localIdentity.publicKey, endpoints: bDenied.getLocalEndpoints() })
    await assert.rejects(
      a.connect(bDenied.localIdentity.id, { timeoutMs: 5_000 }),
      { code: 'TRUST_DENIED' },
    )

    a.addDevice({ id: bAllowed.localIdentity.id, publicKey: bAllowed.localIdentity.publicKey, endpoints: bAllowed.getLocalEndpoints() })
    const ch = await a.openChannel(bAllowed.localIdentity.id, '/test/dedicated/1', { connection: 'dedicated' })
    await ch.write(Buffer.from('isolated-stream', 'utf8'))
    await ch.closeWrite()
    assert.equal((await readAll(ch)).toString('utf8'), 'ded:isolated-stream')
    await ch.close()

    await derpA.setAllowedRelays([])
    assert.equal(derpA.getLocalAddresses().length, 0)
    assert.equal(derpA.canDial(bAllowed.getLocalEndpoints()[0]), false)
  } finally {
    await a.stop()
    await bDenied.stop()
    await bAllowed.stop()
    await derpServer.stop()
  }
})

test('dialCandidates reserves fallback budget so hanging WebRTC (15s timeout) never starves DERP even with 10s dialTimeoutMs', async () => {
  const derpServer = new MockDerpServer()
  const derpUrl = await derpServer.start()

  const a = createMemoryRuntime({
    groups: { default: { transportOrder: ['lan-tcp', 'webrtc', 'derp'] } },
    limits: { dialTimeoutMs: 10_000 },
  })
  const b = createMemoryRuntime({
    groups: { default: { transportOrder: ['lan-tcp', 'webrtc', 'derp'] } },
    limits: { dialTimeoutMs: 10_000 },
  })

  const tcpA = new DNTcpTransportProvider({
    name: 'lan-tcp',
    type: 'lan-tcp',
    listen: { host: '127.0.0.1', port: 0 },
    advertiseHosts: ['127.0.0.1'],
    capabilities: { multiplex: true, dedicated: false },
    maxPending: 16,
    dialTimeoutMs: 1_500,
    closeTimeoutMs: 2_000,
    allowDial: () => true,
  })
  const signalingA = new DNManualSignalingExchange()
  // Sink all offers to simulate a strict enterprise firewall silently dropping UDP/STUN/ICE.
  signalingA.onOutgoing(() => {})
  const webrtcA = new DNWebRTCTransportProvider({
    name: 'webrtc',
    type: 'webrtc',
    signaling: signalingA,
    dialTimeoutMs: 15_000,
  })
  const derpA = new DNDerpTransportProvider({
    name: 'derp',
    type: 'derp',
    derpUrls: [derpUrl],
    dialTimeoutMs: 15_000,
  })
  const derpB = new DNDerpTransportProvider({
    name: 'derp',
    type: 'derp',
    derpUrls: [derpUrl],
    dialTimeoutMs: 15_000,
  })

  a.registerTransport(tcpA)
  a.registerTransport(webrtcA)
  a.registerTransport(derpA)
  b.registerTransport(derpB)

  b.handle('/test/echo/1', async (ch) => {
    const chunk = await ch.read()
    if (chunk) await ch.write(Buffer.concat([Buffer.from('derp-ok:'), Buffer.from(chunk)]))
    await ch.closeWrite()
    await ch.close()
  })

  await a.start()
  await b.start()
  try {
    await Promise.all([derpA.waitReady(5_000), derpB.waitReady(5_000)])

    const failedEvents = []
    a.subscribe((ev) => {
      if (ev.type === 'connection-failed') failedEvents.push(ev)
    })

    // Exact P0 failure scenario:
    // 1) lan-tcp fails fast (ECONNREFUSED / RST)
    // 2) webrtc hangs forever with a 15s provider timeout (exceeding the 10s global dialTimeoutMs)
    // 3) derp is 3rd in transportOrder and must still receive reserved fallback budget and succeed
    a.addDevice({
      id: b.localIdentity.id,
      publicKey: b.localIdentity.publicKey,
      endpoints: [
        { transport: 'lan-tcp', address: { host: '127.0.0.1', port: 1 } },
        { transport: 'webrtc', address: { signaling: 'manual', peerRef: b.localIdentity.id } },
        ...b.getLocalEndpoints().filter((e) => e.transport === 'derp'),
      ],
    })

    const startedAt = Date.now()
    const conn = await a.connect(b.localIdentity.id, { group: 'default' })
    const elapsedMs = Date.now() - startedAt

    assert.equal(conn.transport, 'derp')
    assert.equal(conn.path?.kind, 'relay')
    assert.equal(conn.path?.route, 'derp')
    assert.equal(conn.path?.relayUrl, derpUrl)
    assert.ok(elapsedMs < 9_500, `Expected fallback to DERP before 10s global deadline (took ${elapsedMs}ms)`)

    const failedTransports = failedEvents.map((ev) => ev.endpoint?.transport)
    assert.ok(failedTransports.includes('lan-tcp'), 'Expected lan-tcp candidate failure to be recorded')
    assert.ok(failedTransports.includes('webrtc'), 'Expected hanging webrtc candidate to be aborted before starving derp')
    const webrtcFailure = failedEvents.find((ev) => ev.endpoint?.transport === 'webrtc')
    assert.equal(webrtcFailure?.error.code, 'CONNECT_TIMEOUT')

    const ch = await a.openChannel(b.localIdentity.id, '/test/echo/1', { group: 'default', connection: 'shared' })
    assert.equal(ch.connectionId, conn.id)
    await ch.write(Buffer.from('zero-udp', 'utf8'))
    assert.equal(await readOnceText(ch), 'derp-ok:zero-udp')
    await ch.close()
  } finally {
    await a.stop()
    await b.stop()
    await derpServer.stop()
  }
})

test('openChannel (auto policy) reserves fallback budget across hanging transports and nudges DERP out of boot reconnect backoff', async () => {
  // Reserve an ephemeral port, close it so the DERP server is transiently unreachable at boot, then bind later.
  const probe = http.createServer()
  await new Promise((resolve) => probe.listen(0, '127.0.0.1', resolve))
  const reservedPort = probe.address().port
  await new Promise((resolve) => probe.close(resolve))
  const derpUrl = `http://127.0.0.1:${reservedPort}/derp`

  const a = createMemoryRuntime({
    groups: { default: { transportOrder: ['lan-tcp', 'webrtc', 'derp'] } },
    limits: { dialTimeoutMs: 3_000, openChannelTimeoutMs: 3_000 },
  })
  const b = createMemoryRuntime({
    groups: { default: { transportOrder: ['derp'] } },
    limits: { dialTimeoutMs: 3_000, openChannelTimeoutMs: 3_000 },
  })

  const tcpA = new DNTcpTransportProvider({
    name: 'lan-tcp',
    type: 'lan-tcp',
    listen: { host: '127.0.0.1', port: 0 },
    advertiseHosts: ['127.0.0.1'],
    capabilities: { multiplex: true, dedicated: false },
    maxPending: 16,
    dialTimeoutMs: 1_500,
    closeTimeoutMs: 2_000,
    allowDial: () => true,
  })
  let webrtcDialAttempts = 0
  let webrtcAbortedByBudget = false
  const hangingWebrtc = {
    name: 'webrtc',
    type: 'webrtc',
    capabilities: { multiplex: true, dedicated: true },
    dialTimeoutMs: 15_000,
    canDial: (endpoint) => endpoint.transport === 'webrtc',
    start: () => {},
    stop: () => {},
    dial: (_endpoint, context) => new Promise((_resolve, reject) => {
      webrtcDialAttempts += 1
      context.signal?.addEventListener('abort', () => {
        webrtcAbortedByBudget = true
        reject(new Error('webrtc aborted'))
      }, { once: true })
    }),
  }
  // Configure a long reconnect backoff (10s) to prove dial() nudges the DERP client immediately once reachable.
  const derpA = new DNDerpTransportProvider({
    name: 'derp',
    type: 'derp',
    derpUrls: [derpUrl],
    reconnectInitialDelayMs: 10_000,
    reconnectMaxDelayMs: 10_000,
    dialTimeoutMs: 15_000,
  })
  const derpB = new DNDerpTransportProvider({
    name: 'derp',
    type: 'derp',
    derpUrls: [derpUrl],
    reconnectInitialDelayMs: 80,
    reconnectMaxDelayMs: 200,
    dialTimeoutMs: 15_000,
  })

  a.registerTransport(tcpA)
  a.registerTransport(hangingWebrtc)
  a.registerTransport(derpA)
  b.registerTransport(derpB)

  b.handle('/test/auto/1', async (ch) => {
    const chunk = await ch.read()
    if (chunk) await ch.write(Buffer.concat([Buffer.from('auto:'), Buffer.from(chunk)]))
    await ch.closeWrite()
    await ch.close()
  })

  const derpServer = new MockDerpServer()
  await a.start()
  await b.start()
  try {
    // Allow derpA's initial boot connect attempt to fail and enter its 10s reconnect backoff.
    await new Promise((r) => setTimeout(r, 150))
    assert.equal(derpA.isConnected(), false)

    // Now bring the DERP server online; derpB connects quickly while derpA is still sleeping on 10s backoff.
    await derpServer.start(reservedPort)
    await derpB.waitReady(3_000)

    a.addDevice({
      id: b.localIdentity.id,
      publicKey: b.localIdentity.publicKey,
      endpoints: [
        { transport: 'lan-tcp', address: { host: '127.0.0.1', port: 1 } },
        { transport: 'webrtc', address: { signaling: 'manual', peerRef: b.localIdentity.id } },
        ...b.getLocalEndpoints().filter((e) => e.transport === 'derp'),
      ],
    })

    const ch = await a.openChannel(b.localIdentity.id, '/test/auto/1', { group: 'default' })
    assert.equal(webrtcDialAttempts, 1, 'hanging webrtc tier must not be re-dialed in dedicated mode after timeout')
    assert.equal(webrtcAbortedByBudget, true, 'hanging webrtc dial must be aborted when its tier budget expires')
    assert.equal(derpA.isConnected(), true, 'derpA must recover immediately when dial() nudges reconnect')

    await ch.write(Buffer.from('recovered', 'utf8'))
    assert.equal(await readOnceText(ch), 'auto:recovered')
    await ch.close()
  } finally {
    await a.stop()
    await b.stop()
    await derpServer.stop().catch(() => {})
  }
})

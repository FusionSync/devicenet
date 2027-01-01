import assert from 'node:assert/strict'
import { createHash, generateKeyPairSync, getCiphers, randomBytes, sign } from 'node:crypto'
import { readdirSync, readFileSync, statSync } from 'node:fs'
import http from 'node:http'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { x25519 } from '@noble/curves/ed25519.js'
import { createDeviceNetwork, DNDerpTransportProvider } from '../dist/index.js'
import {
  BORINGSSL_SAFE_AEAD_CIPHERS,
  DERP_MAGIC,
  DERP_PROTOCOL_VERSION,
  DNDerpConnection,
  DNManualDiscoveryProvider,
  DerpFrameParser,
  DerpFrameType,
  E2E_AUTH_TAG_BYTES,
  E2E_CIPHER_ALGORITHM,
  E2E_PROTOCOL_VERSION,
  OUTER_MAGIC,
  OUTER_MAGIC_V1,
  OuterPacketKind,
  detectIncompatibleOuterPacket,
  encodeDerpFrame,
  encodeOuterPacketWithMagic,
  naclBoxOpen,
  naclBoxSeal,
  openE2EFrame,
  parseOuterPacket,
  sealE2EFrame,
} from '../dist/builtins/index.js'

// Exact cipher allowlist supported by both OpenSSL Node and Electron's BoringSSL node:crypto.
const BORINGSSL_SAFE_CIPHERS = new Set([
  'aes-128-cbc',
  'aes-128-cfb',
  'aes-128-ctr',
  'aes-128-ecb',
  'aes-128-gcm',
  'aes-128-ofb',
  'aes-192-cbc',
  'aes-192-ctr',
  'aes-192-ecb',
  'aes-192-gcm',
  'aes-192-ofb',
  'aes-256-cbc',
  'aes-256-cfb',
  'aes-256-ctr',
  'aes-256-ecb',
  'aes-256-gcm',
  'aes-256-ofb',
])

const BORINGSSL_SAFE_HASHES = new Set([
  'md5',
  'sha1',
  'sha224',
  'sha256',
  'sha384',
  'sha512',
  'sha512-256',
])

function listTsFiles(dir) {
  const results = []
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry)
    const st = statSync(full)
    if (st.isDirectory()) {
      results.push(...listTsFiles(full))
    } else if (entry.endsWith('.ts')) {
      results.push(full)
    }
  }
  return results
}

function makeTestIdentity() {
  const kp = generateKeyPairSync('ed25519')
  const spki = kp.publicKey.export({ type: 'spki', format: 'der' })
  const rawPub = Uint8Array.from(spki.subarray(-32))
  const id = createHash('sha256').update(rawPub).digest('hex')
  return {
    identity: { id, publicKey: rawPub },
    keyHolder: {
      sign: async (data) => Uint8Array.from(sign(null, Buffer.from(data), kp.privateKey)),
    },
  }
}

test('BoringSSL allowlist: no source file uses an unsupported node:crypto cipher or hash', () => {
  const srcRoot = resolve('src')
  const files = listTsFiles(srcRoot)
  assert.ok(files.length > 0, 'expected TypeScript source files under src/')

  const cipherCallRe = /\bcreate(?:Cipheriv|Decipheriv)\s*\(\s*([^,)]+)/g
  const hashCallRe = /\b(?:createHash|hkdfSync|hkdf)\s*\(\s*['"`]([^'"`]+)['"`]/g
  const constStringRe = /\bconst\s+([A-Z0-9_]+)\s*=\s*['"`]([^'"`]+)['"`]/g

  let checkedCipherCalls = 0
  let checkedHashCalls = 0

  for (const file of files) {
    const text = readFileSync(file, 'utf8')
    const localConsts = new Map()
    for (const match of text.matchAll(constStringRe)) {
      localConsts.set(match[1], match[2])
    }

    for (const match of text.matchAll(cipherCallRe)) {
      checkedCipherCalls += 1
      const rawArg = match[1].trim()
      const literalMatch = rawArg.match(/^['"`]([^'"`]+)['"`]$/)
      const resolvedCipher = literalMatch ? literalMatch[1] : localConsts.get(rawArg)
      assert.ok(
        resolvedCipher,
        `${file}: createCipheriv/createDecipheriv must use a statically verifiable BoringSSL-safe cipher constant (got ${rawArg})`,
      )
      assert.ok(
        BORINGSSL_SAFE_CIPHERS.has(resolvedCipher),
        `${file}: cipher "${resolvedCipher}" is NOT in the BoringSSL-safe allowlist`,
      )
    }

    for (const match of text.matchAll(hashCallRe)) {
      checkedHashCalls += 1
      const alg = match[1].toLowerCase()
      assert.ok(
        BORINGSSL_SAFE_HASHES.has(alg),
        `${file}: hash algorithm "${alg}" is NOT in the BoringSSL-safe allowlist`,
      )
    }
  }

  assert.ok(checkedCipherCalls >= 2, `expected at least 2 cipher call sites audited (found ${checkedCipherCalls})`)
  assert.ok(checkedHashCalls >= 4, `expected at least 4 hash/hkdf call sites audited (found ${checkedHashCalls})`)

  // Runtime checks on exported DERP E2E cipher constant
  assert.equal(E2E_CIPHER_ALGORITHM, 'aes-256-gcm')
  assert.ok(BORINGSSL_SAFE_AEAD_CIPHERS.includes(E2E_CIPHER_ALGORITHM))
  assert.ok(BORINGSSL_SAFE_CIPHERS.has(E2E_CIPHER_ALGORITHM))
  assert.ok(
    getCiphers().includes(E2E_CIPHER_ALGORITHM),
    `runtime crypto.getCiphers() must expose ${E2E_CIPHER_ALGORITHM}`,
  )
})

test('DERP E2E AES-256-GCM framing round-trip, empty payload, and AAD/tag tamper rejection', () => {
  const key = randomBytes(32)
  const sessionId = randomBytes(16)

  for (const size of [0, 1, 37, 16 * 1024, 60 * 1024]) {
    const plaintext = randomBytes(size)
    const sealed = sealE2EFrame(key, size + 1, sessionId, 0, plaintext)
    assert.equal(sealed.byteLength, size + E2E_AUTH_TAG_BYTES)
    const opened = openE2EFrame(key, size + 1, sessionId, 0, sealed)
    assert.deepEqual(Buffer.from(opened), plaintext)
  }

  // Tamper checks: wrong seq, wrong direction, wrong sessionId, flipped tag bit, wrong key
  const sealed = sealE2EFrame(key, 7, sessionId, 1, Buffer.from('authenticated-payload'))
  assert.throws(() => openE2EFrame(key, 8, sessionId, 1, sealed), { code: 'FRAME_INVALID' })
  assert.throws(() => openE2EFrame(key, 7, sessionId, 0, sealed), { code: 'FRAME_INVALID' })
  const otherSession = Buffer.from(sessionId)
  otherSession[0] ^= 0xff
  assert.throws(() => openE2EFrame(key, 7, otherSession, 1, sealed), { code: 'FRAME_INVALID' })
  const flipped = Buffer.from(sealed)
  flipped[flipped.byteLength - 1] ^= 0x01
  assert.throws(() => openE2EFrame(key, 7, sessionId, 1, flipped), { code: 'FRAME_INVALID' })
  assert.throws(() => openE2EFrame(randomBytes(32), 7, sessionId, 1, sealed), { code: 'FRAME_INVALID' })
  assert.throws(() => openE2EFrame(key, 7, sessionId, 1, Buffer.alloc(E2E_AUTH_TAG_BYTES - 1)), { code: 'FRAME_INVALID' })
})

test('DERP v2 framing ("DND2") cleanly rejects legacy v1 ("DND1") handshakes with PROTOCOL_UNSUPPORTED', async () => {
  assert.equal(E2E_PROTOCOL_VERSION, 2)
  assert.equal(Buffer.from(OUTER_MAGIC).toString('ascii'), 'DND2')
  assert.equal(Buffer.from(OUTER_MAGIC_V1).toString('ascii'), 'DND1')

  const sid = randomBytes(16)
  const v1HelloWire = encodeOuterPacketWithMagic(
    OUTER_MAGIC_V1,
    OuterPacketKind.HandshakeHello,
    sid,
    Buffer.from(JSON.stringify({ kind: 'hello', sessionId: sid.toString('hex') }), 'utf8'),
  )
  assert.equal(parseOuterPacket(v1HelloWire), undefined)
  const incompatible = detectIncompatibleOuterPacket(v1HelloWire)
  assert.ok(incompatible)
  assert.equal(incompatible.magicText, 'DND1')
  assert.equal(incompatible.kind, OuterPacketKind.HandshakeHello)

  // Live mock DERP server test: inject a legacy DND1 HandshakeHello into a real DNDerpTransportProvider
  // and confirm it replies with a matching DND1 HandshakeReject (PROTOCOL_UNSUPPORTED).
  const serverKeys = x25519.keygen(randomBytes(32))
  const fakeV1ClientKeys = x25519.keygen(randomBytes(32))
  const receivedRejects = []
  let v2Socket = null

  const server = http.createServer((_req, res) => {
    res.writeHead(426)
    res.end()
  })
  server.on('upgrade', (_req, socket, head) => {
    const serverPubHex = Buffer.from(serverKeys.publicKey).toString('hex')
    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\n'
      + 'Upgrade: DERP\r\n'
      + 'Connection: Upgrade\r\n'
      + `Derp-Version: ${DERP_PROTOCOL_VERSION}\r\n`
      + `Derp-Public-Key: ${serverPubHex}\r\n\r\n`,
    )
    socket.write(encodeDerpFrame(DerpFrameType.ServerKey, Buffer.concat([Buffer.from(DERP_MAGIC), Buffer.from(serverKeys.publicKey)])))
    const parser = new DerpFrameParser()
    let authed = false
    const onData = (chunk) => {
      for (const raw of parser.push(chunk)) {
        if (!authed && raw.type === DerpFrameType.ClientInfo) {
          const clientPub = Uint8Array.from(raw.payload.subarray(0, 32))
          const nonce = raw.payload.subarray(32, 56)
          const boxed = raw.payload.subarray(56)
          naclBoxOpen(boxed, nonce, clientPub, serverKeys.secretKey)
          authed = true
          v2Socket = socket
          const respNonce = randomBytes(24)
          const respBox = naclBoxSeal(Buffer.from(JSON.stringify({ version: 2 })), respNonce, clientPub, serverKeys.secretKey)
          socket.write(encodeDerpFrame(DerpFrameType.ServerInfo, Buffer.concat([respNonce, respBox])))
        } else if (raw.type === DerpFrameType.SendPacket && raw.payload.byteLength > 32) {
          receivedRejects.push(Uint8Array.from(raw.payload.subarray(32)))
        }
      }
    }
    socket.on('data', onData)
    if (head && head.byteLength > 0) onData(head)
  })

  await new Promise((r) => server.listen(0, '127.0.0.1', r))
  const port = server.address().port
  const derpUrl = `http://127.0.0.1:${port}/derp`

  let savedKey
  const discovery = new DNManualDiscoveryProvider({ load: () => [], save: () => {} })
  const runtime = createDeviceNetwork({
    identityStore: {
      load: async () => savedKey,
      save: async (bytes) => { savedKey = Uint8Array.from(bytes) },
    },
    manualDiscovery: discovery,
  })
  runtime.registerDiscovery(discovery)
  runtime.registerTrust({ name: 'allow', authorize: () => ({ kind: 'allow' }) })
  const provider = new DNDerpTransportProvider({ derpUrls: [derpUrl] })
  runtime.registerTransport(provider)

  await runtime.start()
  try {
    await provider.waitReady(5_000)
    assert.ok(v2Socket)

    // Deliver a legacy DND1 HandshakeHello from fakeV1ClientKeys to the v2 provider.
    const recvPayload = Buffer.concat([Buffer.from(fakeV1ClientKeys.publicKey), v1HelloWire])
    v2Socket.write(encodeDerpFrame(DerpFrameType.RecvPacket, recvPayload))

    const deadline = Date.now() + 2_000
    while (Date.now() < deadline && receivedRejects.length === 0) {
      await new Promise((r) => setTimeout(r, 20))
    }
    assert.equal(receivedRejects.length, 1, 'v2 peer must immediately reply to DND1 hello with HandshakeReject')
    const rejectWire = receivedRejects[0]
    assert.equal(Buffer.from(rejectWire.subarray(0, 4)).toString('ascii'), 'DND1')
    assert.equal(rejectWire[4], OuterPacketKind.HandshakeReject)
    const body = JSON.parse(Buffer.from(rejectWire.subarray(21)).toString('utf8'))
    assert.equal(body.kind, 'reject')
    assert.equal(body.code, 'PROTOCOL_UNSUPPORTED')
    assert.match(body.message, /DND1/)
    assert.match(body.message, /DND2/)
  } finally {
    await runtime.stop()
    v2Socket?.destroy()
    await new Promise((r) => server.close(r))
  }
})

test('Forced DERP crypto errors (handshake seal, receive open, delayed ACK timer) close the connection without crashing the process', async () => {
  const uncaughtErrors = []
  const unhandledRejections = []
  const onUncaught = (err) => uncaughtErrors.push(err)
  const onUnhandled = (err) => unhandledRejections.push(err)
  process.on('uncaughtException', onUncaught)
  process.on('unhandledRejection', onUnhandled)

  try {
    const idA = makeTestIdentity()
    const idB = makeTestIdentity()
    const derpKeyA = randomBytes(32).toString('hex')
    const derpKeyB = randomBytes(32).toString('hex')

    // Helper that links two DNDerpConnection instances in-memory with injectable e2eCrypto.
    function createLinkedPair(opts = {}) {
      const sessionId = randomBytes(16)
      let disposedA = false
      let disposedB = false
      let connA
      let connB

      connA = new DNDerpConnection({
        sessionId,
        initiator: true,
        relayUrl: 'http://127.0.0.1:18089/derp',
        localIdentity: idA.identity,
        localKey: idA.keyHolder,
        localDerpKeyHex: derpKeyA,
        remoteDerpKeyHex: derpKeyB,
        expectedPeerId: idB.identity.id,
        binding: { group: 'default', usage: 'shared' },
        capabilities: { multiplex: true, dedicated: true },
        heartbeatIntervalMs: 0,
        sendPacket: (pkt) => {
          const parsed = parseOuterPacket(pkt)
          if (parsed) queueMicrotask(() => connB.handleIncomingPacket(derpKeyA, parsed))
        },
        onDispose: () => { disposedA = true },
        ...(opts.cryptoA ? { e2eCrypto: opts.cryptoA } : {}),
      })

      connB = new DNDerpConnection({
        sessionId,
        initiator: false,
        relayUrl: 'http://127.0.0.1:18089/derp',
        localIdentity: idB.identity,
        localKey: idB.keyHolder,
        localDerpKeyHex: derpKeyB,
        remoteDerpKeyHex: derpKeyA,
        binding: { group: 'default', usage: 'shared' },
        capabilities: { multiplex: true, dedicated: true },
        heartbeatIntervalMs: 0,
        sendPacket: (pkt) => {
          const parsed = parseOuterPacket(pkt)
          if (parsed) queueMicrotask(() => connA.handleIncomingPacket(derpKeyB, parsed))
        },
        acceptInbound: async () => {},
        onDispose: () => { disposedB = true },
        ...(opts.cryptoB ? { e2eCrypto: opts.cryptoB } : {}),
      })

      return {
        connA,
        connB,
        isDisposedA: () => disposedA,
        isDisposedB: () => disposedB,
      }
    }

    // Case 1: Exact production crash path — seal throws ERR_CRYPTO_UNKNOWN_CIPHER inside
    // handleHandshakeAck -> enqueueReliable -> flushTxQueue -> sealE2EFrame.
    {
      const unknownCipherError = Object.assign(new Error('Unknown cipher'), { code: 'ERR_CRYPTO_UNKNOWN_CIPHER' })
      const { connA, connB, isDisposedA } = createLinkedPair({
        cryptoA: {
          seal: () => { throw unknownCipherError },
          open: openE2EFrame,
        },
      })

      await assert.rejects(
        connA.startOutboundHandshake(),
        (err) => err?.name === 'DNError' && err?.code === 'CONNECTION_FAILED' && /Unknown cipher/.test(err.message),
      )
      const closeInfo = await connA.closed
      assert.equal(closeInfo.kind, 'aborted')
      assert.equal(closeInfo.error.code, 'CONNECTION_FAILED')
      assert.equal(isDisposedA(), true)
      await connB.close()
    }

    // Case 2: Receive/decrypt path — open throws inside handleEncryptedDataPacket after handshake.
    {
      let failOpen = false
      const { connA, connB } = createLinkedPair({
        cryptoB: {
          seal: sealE2EFrame,
          open: (...args) => {
            if (failOpen) {
              throw Object.assign(new Error('Unknown cipher'), { code: 'ERR_CRYPTO_UNKNOWN_CIPHER' })
            }
            return openE2EFrame(...args)
          },
        },
      })
      connB.onChannel(async (req) => {
        const ch = await req.accept()
        ch.resume()
      })

      await connA.startOutboundHandshake()
      failOpen = true
      const openPromise = connA.openChannel('/test/fault/1').catch((err) => err)
      const closeB = await connB.closed
      assert.equal(closeB.kind, 'aborted')
      assert.equal(closeB.error.code, 'CONNECTION_FAILED')
      await connA.close()
      await openPromise
    }

    // Case 3: Timer callback path — seal throws inside delayed ACK setTimeout -> sendStandaloneAck.
    {
      let failAckSeal = false
      const { connA, connB } = createLinkedPair({
        cryptoB: {
          seal: (key, seq, sessionId, direction, plaintext) => {
            if (failAckSeal && (direction === 2 || direction === 3)) {
              throw Object.assign(new Error('Forced timer cipher error'), { code: 'ERR_CRYPTO_UNKNOWN_CIPHER' })
            }
            return sealE2EFrame(key, seq, sessionId, direction, plaintext)
          },
          open: openE2EFrame,
        },
      })
      const inboundErrors = []
      connB.onChannel(async (req) => {
        const ch = await req.accept()
        ch.on('error', (err) => inboundErrors.push(err))
        ch.resume()
      })

      await connA.startOutboundHandshake()
      const ch = await connA.openChannel('/test/timer/1')
      ch.on('error', () => {})
      // Allow handshake/open ACKs to settle, then trigger one data packet so connB schedules delayed ACK timer.
      await new Promise((r) => setTimeout(r, 30))
      failAckSeal = true
      ch.write(Buffer.from('trigger-delayed-ack'))

      // ackDelayTimer is unref()'d so it never keeps a real process alive; keep a ref'd timeout guard in the test.
      let timeoutGuard
      const closeB = await Promise.race([
        connB.closed,
        new Promise((_, reject) => {
          timeoutGuard = setTimeout(() => reject(new Error('Timed out waiting for delayed ACK timer fault')), 2_000)
        }),
      ]).finally(() => clearTimeout(timeoutGuard))
      assert.equal(closeB.kind, 'aborted')
      assert.equal(closeB.error.code, 'CONNECTION_FAILED')
      assert.match(closeB.error.message, /Forced timer cipher error/)
      assert.ok(inboundErrors.some((err) => err?.name === 'DNError' && err?.code === 'CONNECTION_FAILED'))
      ch.destroy()
      await connA.close()
    }

    // Give any queued microtasks/timers a chance to surface unhandled errors.
    await new Promise((r) => setTimeout(r, 50))
    assert.equal(uncaughtErrors.length, 0, `expected 0 uncaughtException events, got ${uncaughtErrors.length}`)
    assert.equal(unhandledRejections.length, 0, `expected 0 unhandledRejection events, got ${unhandledRejections.length}`)
  } finally {
    process.off('uncaughtException', onUncaught)
    process.off('unhandledRejection', onUnhandled)
  }
})

test('DNConnectionManager falls back cleanly when a transport fails with a typed crypto error', async () => {
  const derpServer = http.createServer((_req, res) => { res.writeHead(426); res.end() })
  const serverKeys = x25519.keygen(randomBytes(32))
  const clients = new Map()
  const sockets = new Set()
  derpServer.on('upgrade', (_req, socket, head) => {
    sockets.add(socket)
    const serverPubHex = Buffer.from(serverKeys.publicKey).toString('hex')
    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\n'
      + 'Upgrade: DERP\r\n'
      + 'Connection: Upgrade\r\n'
      + `Derp-Version: ${DERP_PROTOCOL_VERSION}\r\n`
      + `Derp-Public-Key: ${serverPubHex}\r\n\r\n`,
    )
    socket.write(encodeDerpFrame(DerpFrameType.ServerKey, Buffer.concat([Buffer.from(DERP_MAGIC), Buffer.from(serverKeys.publicKey)])))
    const parser = new DerpFrameParser()
    let clientPub = null
    let clientHex = null
    const onData = (chunk) => {
      for (const raw of parser.push(chunk)) {
        if (!clientPub && raw.type === DerpFrameType.ClientInfo) {
          clientPub = Uint8Array.from(raw.payload.subarray(0, 32))
          clientHex = Buffer.from(clientPub).toString('hex')
          naclBoxOpen(raw.payload.subarray(56), raw.payload.subarray(32, 56), clientPub, serverKeys.secretKey)
          clients.set(clientHex, { socket, pub: clientPub })
          const nonce = randomBytes(24)
          const box = naclBoxSeal(Buffer.from(JSON.stringify({ version: 2 })), nonce, clientPub, serverKeys.secretKey)
          socket.write(encodeDerpFrame(DerpFrameType.ServerInfo, Buffer.concat([nonce, box])))
        } else if (raw.type === DerpFrameType.SendPacket && raw.payload.byteLength >= 32) {
          const dstHex = Buffer.from(raw.payload.subarray(0, 32)).toString('hex')
          const dst = clients.get(dstHex)
          if (dst) {
            dst.socket.write(encodeDerpFrame(DerpFrameType.RecvPacket, Buffer.concat([Buffer.from(clientPub), Buffer.from(raw.payload.subarray(32))])))
          }
        }
      }
    }
    socket.on('data', onData)
    socket.once('close', () => {
      sockets.delete(socket)
      if (clientHex) clients.delete(clientHex)
    })
    if (head && head.byteLength > 0) onData(head)
  })
  await new Promise((r) => derpServer.listen(0, '127.0.0.1', r))
  const derpUrl = `http://127.0.0.1:${derpServer.address().port}/derp`

  function makeRuntime(groups) {
    let savedKey
    const discovery = new DNManualDiscoveryProvider({ load: () => [], save: () => {} })
    const runtime = createDeviceNetwork({
      identityStore: {
        load: async () => savedKey,
        save: async (bytes) => { savedKey = Uint8Array.from(bytes) },
      },
      manualDiscovery: discovery,
      ...(groups ? { groups } : {}),
    })
    runtime.registerDiscovery(discovery)
    runtime.registerTrust({ name: 'allow', authorize: () => ({ kind: 'allow' }) })
    return runtime
  }

  const a = makeRuntime({ default: { transportOrder: ['broken-crypto', 'derp'] } })
  const b = makeRuntime()
  const derpA = new DNDerpTransportProvider({ name: 'derp', type: 'derp', derpUrls: [derpUrl] })
  const derpB = new DNDerpTransportProvider({ name: 'derp', type: 'derp', derpUrls: [derpUrl] })

  let brokenDialCount = 0
  a.registerTransport({
    name: 'broken-crypto',
    type: 'broken-crypto',
    capabilities: { multiplex: true, dedicated: true },
    dialTimeoutMs: 2_000,
    canDial: (ep) => ep.transport === 'broken-crypto',
    start: () => {},
    stop: () => {},
    dial: async () => {
      brokenDialCount += 1
      const err = new Error('DERP end-to-end frame encryption failed')
      err.name = 'DNError'
      err.code = 'CONNECTION_FAILED'
      throw err
    },
  })
  a.registerTransport(derpA)
  b.registerTransport(derpB)

  await a.start()
  await b.start()
  try {
    await Promise.all([derpA.waitReady(5_000), derpB.waitReady(5_000)])
    a.addDevice({
      id: b.localIdentity.id,
      publicKey: b.localIdentity.publicKey,
      endpoints: [
        { transport: 'broken-crypto', address: 'simulated' },
        ...b.getLocalEndpoints(),
      ],
    })
    const conn = await a.connect(b.localIdentity.id)
    assert.equal(brokenDialCount, 1)
    assert.equal(conn.transport, 'derp')
    assert.equal(conn.path?.kind, 'relay')
  } finally {
    await a.stop()
    await b.stop()
    for (const sock of sockets) sock.destroy()
    await new Promise((r) => derpServer.close(r))
  }
})

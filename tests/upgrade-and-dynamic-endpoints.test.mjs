import assert from 'node:assert/strict'
import test from 'node:test'
import { createDeviceNetwork } from '../dist/index.js'
import {
  DNManualDiscoveryProvider,
  DNRelayTransportProvider,
  DNTcpTransportProvider,
} from '../dist/builtins/index.js'

function createMemoryRuntime(groups) {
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
  })
  runtime.registerDiscovery(discovery)
  runtime.registerTrust({ name: 'allow-all', authorize: () => ({ kind: 'allow' }) })
  return runtime
}

async function readOnce(channel, timeoutMs = 5_000) {
  const timer = setTimeout(() => channel.abort(new Error('read timed out')), timeoutMs)
  try {
    const chunk = await channel.read()
    assert.ok(chunk !== null, 'expected chunk before EOF')
    return Buffer.from(chunk).toString('utf8')
  } finally {
    clearTimeout(timer)
  }
}

test('DNTcpTransportProvider.updateAdvertiseHosts updates endpoints without restarting bound TCP port', async () => {
  const rt = createMemoryRuntime()
  const tcpProvider = new DNTcpTransportProvider({
    name: 'lan-tcp',
    type: 'lan-tcp',
    listen: { host: '127.0.0.1', port: 0 },
    advertiseHosts: ['127.0.0.1'],
    capabilities: { multiplex: true, dedicated: false },
    maxPending: 16,
    dialTimeoutMs: 5_000,
    closeTimeoutMs: 2_000,
    allowDial: () => true,
  })
  rt.registerTransport(tcpProvider)

  const endpointEvents = []
  rt.subscribe((ev) => {
    if (ev.type === 'local-endpoints-updated') {
      endpointEvents.push(ev.endpoints)
    }
  })

  await rt.start()
  try {
    const initial = rt.getLocalEndpoints()
    assert.equal(initial.length, 1)
    const initialPort = initial[0].address.port
    assert.ok(initialPort > 0)
    assert.equal(initial[0].address.host, '127.0.0.1')

    const countBefore = endpointEvents.length
    await tcpProvider.updateAdvertiseHosts(['10.0.0.5', '127.0.0.1'])
    assert.equal(endpointEvents.length, countBefore + 1, 'updateAdvertiseHosts must emit local-endpoints-updated')

    const updated = rt.getLocalEndpoints()
    assert.equal(updated.length, 2)
    assert.deepEqual(updated.map((e) => e.address.host), ['10.0.0.5', '127.0.0.1'])
    assert.equal(updated[0].address.port, initialPort, 'TCP listener port must remain identical (no restart)')
    assert.equal(updated[1].address.port, initialPort)

    // Identical hosts must be a no-op
    await tcpProvider.updateAdvertiseHosts(['10.0.0.5', '127.0.0.1'])
    assert.equal(endpointEvents.length, countBefore + 1, 'identical hosts must not emit duplicate event')
  } finally {
    await rt.stop()
  }
})

test('DNRelayTransportProvider supports empty init and hot setAllowedRelays updates', async () => {
  const rt = createMemoryRuntime()
  const relayProvider = new DNRelayTransportProvider({
    name: 'circuit-relay',
    type: 'circuit-relay',
    capabilities: { multiplex: true, dedicated: false },
    config: {},
    relayAddresses: [],
  })
  rt.registerTransport(relayProvider)
  await rt.start()
  try {
    const relayA = '/ip4/127.0.0.1/tcp/19991/p2p/12D3KooWDpJ7As7BWAwRMfu1VU2WCqNjvq387JEYKDBj4kx6nXTN'
    const relayB = '/ip4/127.0.0.1/tcp/19992/p2p/12D3KooWNvSZnPi3RrhrTwEY4LWWfahGNmDozix3K9k555555555'
    const peerEpA = {
      transport: 'circuit-relay',
      address: `${relayA}/p2p-circuit/p2p/12D3KooWGRYZGggbofZZ35482928374651928374651928374651`,
    }
    const peerEpB = {
      transport: 'circuit-relay',
      address: `${relayB}/p2p-circuit/p2p/12D3KooWGRYZGggbofZZ35482928374651928374651928374651`,
    }

    assert.equal(relayProvider.canDial(peerEpA), false, 'empty relay list must deny dialing')
    await relayProvider.setAllowedRelays([relayA])
    assert.equal(relayProvider.canDial(peerEpA), true, 'hot-added relayA must be allowed')
    assert.equal(relayProvider.canDial(peerEpB), false, 'non-configured relayB must be rejected')

    await relayProvider.setAllowedRelays([])
    assert.equal(relayProvider.canDial(peerEpA), false, 'cleared relay list must deny dialing again')
  } finally {
    await rt.stop()
  }
})

test('DNRuntime.upgradeConnection performs Make-Before-Break without interrupting in-flight relay channels', async () => {
  const a = createMemoryRuntime({
    default: { transportOrder: ['direct-tcp', 'sim-relay'] },
  })
  const b = createMemoryRuntime({
    default: { transportOrder: ['direct-tcp', 'sim-relay'] },
  })

  // Simulated relay carrier (TCP underneath but reports path.kind='relay', route='circuit_relay')
  const makeSimRelay = () => new DNTcpTransportProvider({
    name: 'sim-relay',
    type: 'sim-relay',
    listen: { host: '127.0.0.1', port: 0 },
    advertiseHosts: ['127.0.0.1'],
    capabilities: { multiplex: true, dedicated: false },
    maxPending: 16,
    dialTimeoutMs: 5_000,
    closeTimeoutMs: 2_000,
    allowDial: () => true,
    connectionPath: {
      kind: 'relay',
      mechanism: 'circuit-relay',
      route: 'circuit_relay',
      relayUrl: '/ip4/127.0.0.1/tcp/4001/p2p/sim',
    },
  })

  // Real direct TCP transport (reports path.kind='direct', route='lan_tcp')
  const makeDirectTcp = () => new DNTcpTransportProvider({
    name: 'direct-tcp',
    type: 'lan-tcp',
    listen: { host: '127.0.0.1', port: 0 },
    advertiseHosts: ['127.0.0.1'],
    capabilities: { multiplex: true, dedicated: false },
    maxPending: 16,
    dialTimeoutMs: 5_000,
    closeTimeoutMs: 2_000,
    allowDial: () => true,
  })

  a.registerTransport(makeSimRelay())
  a.registerTransport(makeDirectTcp())
  b.registerTransport(makeSimRelay())
  b.registerTransport(makeDirectTcp())

  // Echo server on B that keeps channel open across multiple round-trips
  b.handle('echo/v1', async (ch) => {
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

  const eventsA = []
  a.subscribe((ev) => eventsA.push(ev))

  await a.start()
  await b.start()

  try {
    const bAllEndpoints = b.getLocalEndpoints()
    const bRelayOnly = bAllEndpoints.filter((e) => e.transport === 'sim-relay')
    const bDirectOnly = bAllEndpoints.filter((e) => e.transport === 'lan-tcp')
    assert.equal(bRelayOnly.length, 1)
    assert.equal(bDirectOnly.length, 1)

    // No active connection -> no_active_connection
    const noConnRes = await a.upgradeConnection(b.localIdentity.id)
    assert.equal(noConnRes.upgraded, false)
    assert.equal(noConnRes.reason, 'no_active_connection')

    // Step 1: Advertise ONLY relay endpoint on B, connect A -> B via relay
    a.addDevice({
      id: b.localIdentity.id,
      name: 'node-b',
      publicKey: b.localIdentity.publicKey,
      endpoints: bRelayOnly,
    })

    const relayConn = await a.connect(b.localIdentity.id, { group: 'default' })
    assert.equal(relayConn.path?.kind, 'relay')
    assert.equal(relayConn.path?.route, 'circuit_relay')

    // Open an active long-lived stream on the relay connection
    const chOld = await a.openChannel(b.localIdentity.id, 'echo/v1', { group: 'default', connection: 'shared' })
    assert.equal(chOld.connectionId, relayConn.id)
    await chOld.write(Buffer.from('before-upgrade', 'utf8'))
    assert.equal(await readOnce(chOld), 'echo:before-upgrade')

    // Step 2: While no direct endpoint exists, upgradeConnection returns direct_unavailable without touching relay
    const unavailRes = await a.upgradeConnection(b.localIdentity.id, {
      group: 'default',
      transportOrder: ['direct-tcp'],
    })
    assert.equal(unavailRes.upgraded, false)
    assert.equal(unavailRes.reason, 'direct_unavailable')
    assert.equal(a.getConnections(b.localIdentity.id).length, 1)

    // Step 3: Probe with unreachable direct endpoint -> failed, relay + chOld stay 100% alive
    a.addDevice({
      id: b.localIdentity.id,
      name: 'node-b',
      publicKey: b.localIdentity.publicKey,
      endpoints: [
        ...bRelayOnly,
        { transport: 'lan-tcp', address: { host: '127.0.0.1', port: 1 } },
      ],
    })
    const eventsBeforeFailedProbe = eventsA.length
    const failedProbe = await a.upgradeConnection(b.localIdentity.id, {
      group: 'default',
      transportOrder: ['direct-tcp'],
      timeoutMs: 2_000,
    })
    assert.equal(failedProbe.upgraded, false)
    assert.equal(failedProbe.reason, 'failed')
    // No spurious connection-opened or connection-closed events emitted on failed probe
    const probeEvents = eventsA.slice(eventsBeforeFailedProbe).filter(
      (e) => e.type === 'connection-opened' || e.type === 'connection-closed',
    )
    assert.equal(probeEvents.length, 0, 'failed probe must not emit connection-opened/closed events')
    await chOld.write(Buffer.from('after-failed-probe', 'utf8'))
    assert.equal(await readOnce(chOld), 'echo:after-failed-probe')

    // Step 4: Probe with relay-only transport -> probe_still_relay, quietly closed, relay untouched
    const stillRelay = await a.upgradeConnection(b.localIdentity.id, {
      group: 'default',
      transportOrder: ['sim-relay'],
    })
    assert.equal(stillRelay.upgraded, false)
    assert.equal(stillRelay.reason, 'probe_still_relay')
    assert.equal(a.getConnections(b.localIdentity.id).length, 1)

    // Step 5: Now advertise real direct TCP endpoint and run concurrent upgradeConnection calls
    a.addDevice({
      id: b.localIdentity.id,
      name: 'node-b',
      publicKey: b.localIdentity.publicKey,
      endpoints: [...bRelayOnly, ...bDirectOnly],
    })

    const [up1, up2] = await Promise.all([
      a.upgradeConnection(b.localIdentity.id, { group: 'default', transportOrder: ['direct-tcp'] }),
      a.upgradeConnection(b.localIdentity.id, { group: 'default', transportOrder: ['direct-tcp'] }),
    ])
    assert.deepEqual(up1, up2, 'concurrent upgradeConnection calls must coalesce')
    assert.equal(up1.upgraded, true)
    assert.equal(up1.reason, 'upgraded')
    assert.equal(up1.previousConnectionId, relayConn.id)
    assert.equal(up1.connection?.path?.kind, 'direct')
    assert.equal(up1.connection?.path?.route, 'lan_tcp')

    const openedNew = eventsA.some((e) => e.type === 'connection-opened' && e.connection.id === up1.connection.id)
    const pathUpdatedNew = eventsA.some((e) => e.type === 'connection-path-updated' && e.connection.id === up1.connection.id)
    assert.equal(openedNew, true, 'must emit connection-opened for promoted direct connection')
    assert.equal(pathUpdatedNew, true, 'must emit connection-path-updated for promoted direct connection')

    // Verify NEW channel immediately uses the promoted direct connection
    const chNew = await a.openChannel(b.localIdentity.id, 'echo/v1', { group: 'default', connection: 'shared' })
    assert.equal(chNew.connectionId, up1.connection.id, 'new channels must immediately route over upgraded direct connection')
    await chNew.write(Buffer.from('over-new-direct', 'utf8'))
    assert.equal(await readOnce(chNew), 'echo:over-new-direct')

    // Verify OLD in-flight channel on draining relay connection is 100% uninterrupted!
    await chOld.write(Buffer.from('still-alive-during-drain', 'utf8'))
    assert.equal(await readOnce(chOld), 'echo:still-alive-during-drain')
    const relayClosedWhileActive = eventsA.some((e) => e.type === 'connection-closed' && e.connection.id === relayConn.id)
    assert.equal(relayClosedWhileActive, false, 'draining relay connection must stay open while chOld is active')

    // Verify already_direct on subsequent upgrade call
    const alreadyDirect = await a.upgradeConnection(b.localIdentity.id, { group: 'default' })
    assert.equal(alreadyDirect.upgraded, false)
    assert.equal(alreadyDirect.reason, 'already_direct')
    assert.equal(alreadyDirect.connection?.id, up1.connection.id)

    // Close chOld -> draining relay connection must automatically close with reason='upgraded_to_direct'
    await chOld.close()
    const deadline = Date.now() + 3_000
    let relayCloseEv
    while (Date.now() < deadline) {
      relayCloseEv = eventsA.find((e) => e.type === 'connection-closed' && e.connection.id === relayConn.id)
      if (relayCloseEv) break
      await new Promise((r) => setTimeout(r, 25))
    }
    assert.ok(relayCloseEv, 'draining relay connection must automatically close once active channels reach 0')
    assert.equal(relayCloseEv.reason.kind, 'normal')
    assert.equal(relayCloseEv.reason.reason, 'upgraded_to_direct')

    // Direct channel stays completely healthy after old relay drained & closed
    await chNew.write(Buffer.from('direct-survives-drain', 'utf8'))
    assert.equal(await readOnce(chNew), 'echo:direct-survives-drain')
    await chNew.close()
  } finally {
    await a.stop()
    await b.stop()
  }
})

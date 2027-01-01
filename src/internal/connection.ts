import { createLogger, errorCode } from './logger.js'
const log = createLogger('core:connection')
import type * as C from '../contracts/index.js'
import { DNError } from '../errors.js'
import type { ProviderRef, TransportEntry, NormalizedChannelOptions, ConnectionCandidate, ConnectionExpectation, ChannelLease, ConnectionManagerOptions, PendingDial } from './types.js'
import { DNManagedConnection } from './managed-connection.js'
import { DNManagedChannel } from './channel.js'

/** Minimum fallback budget (ms) preserved per remaining distinct transport tier. */
const MIN_FALLBACK_TIER_RESERVE_MS = 4_000
/** Minimum fallback budget (ms) preserved per remaining backup endpoint within the same transport tier. */
const MIN_SAME_TIER_RESERVE_MS = 2_000

export class DNConnectionManager {
  private readonly options: ConnectionManagerOptions
  private readonly connections = new Map<string, DNManagedConnection>()
  private readonly pendingDials = new Map<string, PendingDial>()
  private readonly pendingUpgrades = new Map<string, Promise<C.DNUpgradeConnectionResult>>()
  private readonly refreshTimers = new Map<string, ReturnType<typeof setTimeout>>()
  private readonly deviceFailures = new Map<C.DeviceId, C.DNErrorCode>()
  private pendingAdmissions = 0
  private pendingWriteBytes = 0
  private pendingReadBytes = 0
  private activeChannelSlots = 0
  private activeDials = 0
  private readonly pendingConnections = new Map<C.DeviceId, number>()
  private readonly pendingGroups = new Map<string, number>()
  private readonly carrierAdmissions = new Map<string, { carrier: C.DNTransportConnection; result: Promise<DNManagedConnection> }>()
  private readonly pendingManagedConnections = new Set<DNManagedConnection>()
  private readonly reconnectRequests = new Map<string, {
    deviceId: C.DeviceId
    group: string
    transport?: string
    attempts: number
    timer?: ReturnType<typeof setTimeout>
    running: boolean
  }>()
  private stopped = false

  constructor(options: ConnectionManagerOptions) { this.options = options }

  async openChannel(id: C.DeviceId, protocol: C.ProtocolId, options?: C.DNChannelOptions): Promise<C.DNChannel> {
    this.assertRunning()
    const normalized = this.normalize(options)
    log.debug('channel.request peer=%s protocol=%j group=%j policy=%s', id, protocol, normalized.group, normalized.policy)
    const lease = await this.acquireForChannel(id, normalized)
    try {
      const byteChannel = await this.withTimeout(lease.connection.carrier.openChannel(protocol, { signal: normalized.signal, timeoutMs: this.options.limits.openChannelTimeoutMs }), normalized.deadline, normalized.signal, (late) => late.destroy())
      if (lease.connection.state === 'closed' || !this.options.trust.isCurrent(lease.connection.authorization!) || normalized.signal?.aborted) {
        byteChannel.destroy()
        throw new DNError(normalized.signal?.aborted ? 'CANCELLED' : lease.connection.state === 'closed' ? 'CONNECTION_LOST' : 'TRUST_EXPIRED', 'DNChannel owner is no longer active')
      }
      const channel = this.wrapChannel(lease, byteChannel, protocol, normalized.signal)
      lease.connection.attach(lease.slot, channel)
      log.info('channel.opened id=%s connection=%s protocol=%j', channel.id, channel.connectionId, channel.protocol)
      if (lease.connection.binding.usage === 'shared') this.rememberReconnect(id, normalized)
      this.options.emit({ type: 'channel-opened', channel: channel.snapshot() })
      return channel
    } catch (error) {
      log.error('channel.open.failed id=%s code=%s', lease.connection.id, errorCode(error))
      lease.slot.release()
      if (lease.connection.binding.usage === 'dedicated') await lease.connection.close()
      throw error
    }
  }

  async connect(id: C.DeviceId, options?: C.DNConnectOptions): Promise<C.DNConnectionInfo> {
    this.assertRunning()
    const normalized = this.normalize(options, this.options.limits.dialTimeoutMs)
    const connection = await this.acquireSharedConnection(id, normalized)
    this.rememberReconnect(id, normalized)
    return connection.snapshot()
  }

  /**
   * Make-Before-Break relay-to-direct upgrade for an active shared connection.
   * Never interrupts the existing relay connection before a direct candidate is
   * established and verified (`path.kind === 'direct'`).
   */
  async upgradeConnection(id: C.DeviceId, options?: C.DNUpgradeConnectionOptions): Promise<C.DNUpgradeConnectionResult> {
    this.assertRunning()
    const group = options?.group ?? 'default'
    if (group.length === 0 || group.length > this.options.limits.maxGroupLength) {
      throw new TypeError('Invalid channel group')
    }
    const key = `${id}|${group}`
    const inFlight = this.pendingUpgrades.get(key)
    if (inFlight) return inFlight

    const task = this.runUpgradeConnection(id, group, options)
    this.pendingUpgrades.set(key, task)
    try {
      return await task
    } finally {
      if (this.pendingUpgrades.get(key) === task) {
        this.pendingUpgrades.delete(key)
      }
    }
  }

  private async runUpgradeConnection(
    id: C.DeviceId,
    group: string,
    options?: C.DNUpgradeConnectionOptions,
  ): Promise<C.DNUpgradeConnectionResult> {
    const current = this.findReusableConnection(id, {
      policy: 'shared',
      group,
      deadline: Date.now() + this.options.limits.dialTimeoutMs,
    }, false)
    if (!current) {
      return { upgraded: false, reason: 'no_active_connection' }
    }
    if (current.carrier.path?.kind === 'direct') {
      return {
        upgraded: false,
        reason: 'already_direct',
        previousConnectionId: current.id,
        connection: current.snapshot(),
      }
    }

    const timeoutMs = options?.timeoutMs ?? this.options.limits.dialTimeoutMs
    const deadline = Date.now() + Math.max(100, timeoutMs)
    const candidates = this.selectDirectUpgradeCandidates(id, group, options?.transportOrder)
    if (candidates.length === 0) {
      return {
        upgraded: false,
        reason: 'direct_unavailable',
        previousConnectionId: current.id,
      }
    }

    const probeController = new AbortController()
    const onStop = () => probeController.abort()
    this.options.signal.addEventListener('abort', onStop, { once: true })

    let sawRelay = false
    let lastError: Error | undefined

    try {
      for (let index = 0; index < candidates.length; index++) {
        const candidate = candidates[index]!
        if (this.stopped || this.options.signal.aborted || current.state !== 'connected' || current.isDraining) {
          break
        }
        const remainingMs = deadline - Date.now()
        if (remainingMs <= 0) {
          lastError = new DNError('CONNECT_TIMEOUT', 'Direct upgrade probe timed out')
          break
        }
        const { remainingDistinctTiers, remainingSameTier } = this.countRemainingCandidates(candidates, index)
        const attemptTimeoutMs = this.computeCandidateTimeoutMs(
          remainingMs,
          candidate.entry.provider,
          remainingDistinctTiers,
          remainingSameTier,
        )
        let provisional: DNManagedConnection | undefined
        try {
          provisional = await this.dialCandidate(
            candidate,
            id,
            probeController.signal,
            attemptTimeoutMs,
            true,
          )
        } catch (error) {
          lastError = error instanceof Error ? error : new Error(String(error))
          log.debug('upgrade.probe.failed peer=%s provider=%j code=%s', id, candidate.entry.ref.name, errorCode(lastError))
          continue
        }

        const pathKind = provisional.carrier.path?.kind
        if (pathKind !== 'direct') {
          if (pathKind === 'relay') sawRelay = true
          provisional.suppressCloseEvent = true
          await provisional.close().catch(() => provisional?.abort(new Error('Upgrade probe did not reach direct path')))
          continue
        }

        // Re-check current connection & runtime state before atomic Make-Before-Break promotion
        if (this.stopped || this.options.signal.aborted || current.state !== 'connected' || current.isDraining) {
          provisional.suppressCloseEvent = true
          await provisional.close().catch(() => {})
          return {
            upgraded: false,
            reason: current.isDraining ? 'already_direct' : 'no_active_connection',
            previousConnectionId: current.id,
          }
        }

        // Atomically promote direct candidate into primary shared slot and drain old relay connection
        this.connections.set(provisional.id, provisional)
        current.markDraining('upgraded_to_direct')
        this.markReconnectActive(provisional)
        const snapshot = provisional.snapshot()
        log.info('connection.upgraded peer=%s old=%s new=%s provider=%j route=%s', id, current.id, provisional.id, candidate.entry.ref.name, snapshot.path?.route ?? 'direct')
        this.options.emit({ type: 'connection-opened', connection: snapshot })
        this.options.emit({ type: 'connection-path-updated', connection: snapshot })
        this.scheduleTrustRefresh(provisional)

        return {
          upgraded: true,
          reason: 'upgraded',
          previousConnectionId: current.id,
          connection: snapshot,
        }
      }
    } finally {
      this.options.signal.removeEventListener('abort', onStop)
    }

    if (sawRelay) {
      return {
        upgraded: false,
        reason: 'probe_still_relay',
        previousConnectionId: current.id,
      }
    }
    return {
      upgraded: false,
      reason: 'failed',
      previousConnectionId: current.id,
      ...(lastError ? { error: lastError.message } : {}),
    }
  }

  private selectDirectUpgradeCandidates(
    id: C.DeviceId,
    group: string,
    transportOrder?: readonly string[],
  ): readonly ConnectionCandidate[] {
    const base = this.selectCandidates(id, {
      policy: 'shared',
      group,
      deadline: Date.now() + this.options.limits.dialTimeoutMs,
    }).filter((candidate) => candidate.entry.provider.capabilities.multiplex)

    if (transportOrder && transportOrder.length > 0) {
      const order = new Map(transportOrder.map((name, index) => [name, index]))
      return base
        .filter((candidate) => order.has(candidate.entry.ref.name))
        .sort((a, b) => (order.get(a.entry.ref.name) ?? Number.MAX_SAFE_INTEGER) - (order.get(b.entry.ref.name) ?? Number.MAX_SAFE_INTEGER))
    }

    return base.filter((candidate) => {
      const providerType = String(candidate.entry.provider.type).toLowerCase()
      const endpointType = String(candidate.endpoint.transport).toLowerCase()
      return !providerType.includes('relay')
        && !endpointType.includes('relay')
        && !providerType.includes('derp')
        && !endpointType.includes('derp')
    })
  }

  async accept(entry: TransportEntry, carrier: C.DNTransportConnection): Promise<void> {
    this.assertRunning()
    if (this.pendingAdmissions >= this.options.limits.maxPendingAdmissions) {
      throw new DNError('RESOURCE_LIMIT', 'Pending admission limit exceeded')
    }
    this.pendingAdmissions += 1
    try {
      await this.admit(entry, carrier, 'inbound', this.options.signal)
    } finally {
      this.pendingAdmissions -= 1
    }
  }

  async disconnect(id: C.DeviceId, options?: C.DNDisconnectOptions): Promise<void> {
    const group = options?.group
    const force = options?.force === true
    const reason = options?.reason ?? (force ? 'Connection forcibly disconnected' : 'Connection was disconnected')
    this.clearReconnectRequests(id, group)
    for (const [key, pending] of this.pendingDials) {
      if (!key.startsWith(`${id}|`)) continue
      if (group !== undefined && !key.startsWith(`${id}|${group}|`)) continue
      pending.controller.abort()
    }
    for (const connection of [...this.pendingManagedConnections]) {
      if (connection.peer.id !== id) continue
      if (group !== undefined && connection.binding.group !== group) continue
      connection.abort(new DNError(force ? 'TRUST_EXPIRED' : 'CANCELLED', reason))
    }
    const matching = [...this.connections.values()].filter(
      (connection) => connection.peer.id === id && (group === undefined || connection.binding.group === group),
    )
    if (force) {
      for (const connection of matching) {
        connection.abort(new DNError('TRUST_EXPIRED', reason))
      }
      return
    }
    await Promise.all(matching.map((connection) => connection.close()))
  }

  async closeProviderConnections(ref: ProviderRef): Promise<void> {
    const owned = [...this.connections.values(), ...this.pendingManagedConnections].filter((connection) => connection.entry.ref.kind === ref.kind && connection.entry.ref.name === ref.name && connection.entry.ref.generation === ref.generation)
    await Promise.all(owned.map((connection) => connection.close()))
  }

  async revalidate(deviceId?: C.DeviceId): Promise<void> {
    this.options.trust.invalidate(deviceId)
    const affected = [...this.connections.values()].filter((connection) => deviceId === undefined || connection.peer.id === deviceId)
    await Promise.all(affected.map(async (connection) => {
      if (connection.state === 'closed') return
      try {
        const grant = await this.options.trust.authorize(connection.peer, {
          direction: connection.direction,
          transportType: connection.entry.provider.type,
          providerName: connection.entry.ref.name,
          group: connection.binding.group,
        }, connection.signal)
        connection.setAuthorization(grant)
        this.scheduleTrustRefresh(connection)
      } catch {
        connection.abort(new Error('Trust authorization is no longer valid'))
      }
    }))
  }

  getConnections(deviceId?: C.DeviceId): readonly C.DNConnectionInfo[] {
    return [...this.connections.values()].filter((connection) => deviceId === undefined || connection.peer.id === deviceId).map((connection) => connection.snapshot())
  }
  getChannels(deviceId?: C.DeviceId): readonly C.DNChannelInfo[] {
    return [...this.connections.values()].filter((connection) => deviceId === undefined || connection.peer.id === deviceId).flatMap((connection) => connection.listChannels())
  }
  getDeviceStatus(id: C.DeviceId): Pick<C.DNDeviceState, 'connection' | 'lastError'> {
    const current = [...this.connections.values()].some((connection) => connection.peer.id === id && connection.state === 'connected')
    if (current) return { connection: 'connected' }
    if ([...this.connections.values()].some((connection) => connection.peer.id === id && connection.state === 'pending')) return { connection: 'connecting' }
    const lastError = this.deviceFailures.get(id)
    return lastError ? { connection: 'failed', lastError } : { connection: 'disconnected' }
  }

  async stop(): Promise<void> {
    if (this.stopped) return
    this.stopped = true
    for (const request of this.reconnectRequests.values()) if (request.timer) clearTimeout(request.timer)
    this.reconnectRequests.clear()
    for (const pending of this.pendingDials.values()) pending.controller.abort()
    await Promise.all([...this.connections.values()].map((connection) => connection.close()))
    for (const timer of this.refreshTimers.values()) clearTimeout(timer)
    this.refreshTimers.clear()
    this.connections.clear()
  }

  private normalize(options: C.DNChannelOptions = {}, defaultTimeoutMs = this.options.limits.openChannelTimeoutMs): NormalizedChannelOptions {
    const group = options.group ?? 'default'
    if (group.length === 0 || group.length > this.options.limits.maxGroupLength) throw new TypeError('Invalid channel group')
    const policy = options.connection ?? 'auto'
    const timeoutMs = options.timeoutMs ?? defaultTimeoutMs
    return { policy, group, transport: options.transport, signal: options.signal, deadline: Date.now() + timeoutMs }
  }

  private selectCandidates(id: C.DeviceId, options: NormalizedChannelOptions): readonly ConnectionCandidate[] {
    const route = this.options.groups[options.group]
    const candidates: ConnectionCandidate[] = []
    for (const candidate of this.options.directory.getCandidates(id)) {
      for (const entry of this.options.providers.matchTransports(candidate.endpoint)) {
        if (options.transport && entry.ref.name !== options.transport) continue
        if (route?.transports && !route.transports.includes(entry.ref.name)) continue
        candidates.push({ entry, endpoint: candidate.endpoint, binding: { group: options.group, usage: options.policy === 'dedicated' ? 'dedicated' : 'shared' } })
      }
    }
    if (route?.transportOrder?.length) {
      const order = new Map(route.transportOrder.map((name, index) => [name, index]))
      return candidates.sort((a, b) => (order.get(a.entry.ref.name) ?? Number.MAX_SAFE_INTEGER) - (order.get(b.entry.ref.name) ?? Number.MAX_SAFE_INTEGER))
    }
    return candidates
  }

  private findReusable(id: C.DeviceId, options: NormalizedChannelOptions): DNManagedConnection | undefined {
    if (options.policy === 'dedicated') return undefined
    return this.findReusableConnection(id, options, true)
  }

  private findReusableConnection(id: C.DeviceId, options: NormalizedChannelOptions, requireChannel: boolean): DNManagedConnection | undefined {
    const route = this.options.groups[options.group]
    const order = new Map((route?.transportOrder ?? []).map((name, index) => [name, index]))
    return [...this.connections.values()]
      .filter((connection) => connection.peer.id === id
      && connection.binding.group === options.group
      && connection.binding.usage === 'shared'
      && connection.state === 'connected'
      && !connection.isDraining
      && (!options.transport || connection.entry.ref.name === options.transport)
      && (!route?.transports || route.transports.includes(connection.entry.ref.name))
      && this.options.trust.isCurrent(connection.authorization!)
      && (!requireChannel || connection.canReserve('outbound')))
      .sort((a, b) => {
        const directDelta = (a.carrier.path?.kind === 'direct' ? 0 : 1) - (b.carrier.path?.kind === 'direct' ? 0 : 1)
        if (directDelta !== 0) return directDelta
        return (order.get(a.entry.ref.name) ?? Number.MAX_SAFE_INTEGER) - (order.get(b.entry.ref.name) ?? Number.MAX_SAFE_INTEGER)
      })[0]
  }

  private async acquireForChannel(id: C.DeviceId, options: NormalizedChannelOptions): Promise<ChannelLease> {
    const reusable = this.findReusable(id, options)
    if (reusable) { log.debug('connection.reuse id=%s peer=%s', reusable.id, id); return { connection: reusable, slot: reusable.reserve('outbound') } }
    const candidates = this.selectCandidates(id, options)
    const hasMultiplex = candidates.some((candidate) => candidate.entry.provider.capabilities.multiplex)
    const hasDedicated = candidates.some((candidate) => candidate.entry.provider.capabilities.dedicated)
    let connection: DNManagedConnection
    if (options.policy === 'shared') {
      if (!hasMultiplex) throw new DNError('CONNECTION_POLICY_UNSUPPORTED', 'No multiplex transport supports shared connections')
      connection = await this.acquireSharedConnection(id, options, true)
    } else if (options.policy === 'dedicated') {
      if (!hasDedicated) throw new DNError('CONNECTION_POLICY_UNSUPPORTED', 'No transport supports dedicated connections')
      connection = await this.dialCandidates(id, options, 'dedicated')
    } else {
      connection = await this.acquireAutomaticConnection(id, options, candidates, hasMultiplex, hasDedicated)
    }
    try {
      return { connection, slot: connection.reserve('outbound') }
    } catch (error) {
      if (connection.binding.usage === 'dedicated') await connection.close()
      throw error
    }
  }

  private async acquireAutomaticConnection(id: C.DeviceId, options: NormalizedChannelOptions, candidates: readonly ConnectionCandidate[], hasMultiplex: boolean, hasDedicated: boolean): Promise<DNManagedConnection> {
    if (!hasMultiplex && !hasDedicated) throw new DNError('CONNECTION_POLICY_UNSUPPORTED', 'No transport supports a usable connection policy')
    const tiers: ConnectionCandidate[] = []
    const seen = new Set<string>()
    for (const candidate of candidates) {
      const name = candidate.entry.ref.name
      if (seen.has(name)) continue
      seen.add(name)
      tiers.push(candidate)
    }

    let lastError: Error | undefined
    for (let tierIndex = 0; tierIndex < tiers.length; tierIndex++) {
      const candidate = tiers[tierIndex]!
      const name = candidate.entry.ref.name
      if (options.signal?.aborted || this.options.signal.aborted) {
        throw new DNError('CANCELLED', 'Dial was cancelled')
      }
      const remainingMs = Math.min(this.options.limits.dialTimeoutMs, options.deadline - Date.now())
      if (remainingMs <= 0) {
        lastError = new DNError('CONNECT_TIMEOUT', 'Dial deadline exceeded before remaining transports could be tried')
        break
      }
      const remainingTiers = tiers.length - 1 - tierIndex
      const tierBudgetMs = this.computeTierBudgetMs(remainingMs, remainingTiers)
      const tierDeadline = Math.min(options.deadline, Date.now() + tierBudgetMs)
      const candidateOptions: NormalizedChannelOptions = {
        ...options,
        transport: name,
        deadline: tierDeadline,
      }
      try {
        if (candidate.entry.provider.capabilities.multiplex) {
          try {
            return await this.acquireSharedConnection(id, candidateOptions, true)
          } catch (error) {
            lastError = error instanceof Error ? error : new Error(String(error))
            if (options.signal?.aborted || this.options.signal.aborted) {
              throw new DNError('CANCELLED', 'Dial was cancelled', { cause: error })
            }
            if (!candidate.entry.provider.capabilities.dedicated || !this.isTransientDialError(lastError)) throw lastError
            // Move directly to the next fallback tier if this tier's budget was already exhausted.
            if (Date.now() >= tierDeadline || (lastError instanceof DNError && lastError.code === 'CONNECT_TIMEOUT')) {
              continue
            }
          }
        }
        if (candidate.entry.provider.capabilities.dedicated) return await this.dialCandidates(id, candidateOptions, 'dedicated')
      } catch (error) {
        lastError = error instanceof Error ? error : new Error(String(error))
        if (options.signal?.aborted || this.options.signal.aborted) {
          throw new DNError('CANCELLED', 'Dial was cancelled', { cause: error })
        }
        if (!this.isTransientDialError(lastError)) throw lastError
      }
    }
    throw lastError ?? new DNError('CONNECTION_FAILED', 'All connection candidates failed')
  }

  private async acquireSharedConnection(id: C.DeviceId, options: NormalizedChannelOptions, requireChannel = false): Promise<DNManagedConnection> {
    const reusable = this.findReusableConnection(id, options, requireChannel)
    if (reusable) { log.debug('connection.reuse id=%s peer=%s', reusable.id, id); return reusable }
    const key = `${id}|${options.group}|${options.transport ?? ''}`
    const existing = this.pendingDials.get(key)
    if (existing) {
      existing.waiters += 1
      log.debug('dial.join peer=%s waiters=%d', id, existing.waiters)
      return this.waitForCaller(existing.result, options.signal, options.deadline, () => this.releasePendingDial(key, existing))
    }
    const controller = new AbortController()
    // Bound the shared dial by both the network dialTimeoutMs limit and the
    // caller's deadline so multi-transport fallback budgets fit within the wait.
    const dialOptions: NormalizedChannelOptions = {
      ...options,
      signal: undefined,
      deadline: Math.min(Date.now() + this.options.limits.dialTimeoutMs, options.deadline),
    }
    const result = this.dialCandidates(id, dialOptions, 'shared', controller.signal)
    const pending: PendingDial = { result, controller, deadline: options.deadline, waiters: 1 }
    this.pendingDials.set(key, pending)
    void result.then(() => {
      if (this.pendingDials.get(key) === pending) this.pendingDials.delete(key)
    }, () => {
      if (this.pendingDials.get(key) === pending) this.pendingDials.delete(key)
    })
    return this.waitForCaller(result, options.signal, options.deadline, () => this.releasePendingDial(key, pending))
  }

  private releasePendingDial(key: string, pending: PendingDial): void {
    if (this.pendingDials.get(key) !== pending) return
    pending.waiters = Math.max(0, pending.waiters - 1)
    if (pending.waiters === 0) pending.controller.abort()
  }

  private async dialCandidates(id: C.DeviceId, options: NormalizedChannelOptions, usage: C.ConnectionUsage, signal?: AbortSignal): Promise<DNManagedConnection> {
    const candidates = this.selectCandidates(id, { ...options, policy: usage === 'dedicated' ? 'dedicated' : 'shared' }).filter((candidate) => usage === 'dedicated' ? candidate.entry.provider.capabilities.dedicated : candidate.entry.provider.capabilities.multiplex)
    log.debug('dial.candidates peer=%s group=%j usage=%s count=%d', id, options.group, usage, candidates.length)
    if (candidates.length === 0) throw new DNError('CONNECTION_POLICY_UNSUPPORTED', `No transport supports ${usage} connections`)
    let lastError: Error = new DNError('CONNECTION_FAILED', 'All connection candidates failed')
    const effectiveSignal = signal ?? options.signal ?? this.options.signal
    for (let index = 0; index < candidates.length; index++) {
      const candidate = candidates[index]!
      const remainingMs = Math.min(this.options.limits.dialTimeoutMs, options.deadline - Date.now())
      if (remainingMs <= 0) {
        lastError = new DNError('CONNECT_TIMEOUT', 'Dial deadline exceeded before remaining candidates could be tried')
        break
      }
      const { remainingDistinctTiers, remainingSameTier } = this.countRemainingCandidates(candidates, index)
      const attemptTimeoutMs = this.computeCandidateTimeoutMs(
        remainingMs,
        candidate.entry.provider,
        remainingDistinctTiers,
        remainingSameTier,
      )
      try {
        return await this.dialCandidate(
          { ...candidate, binding: { ...candidate.binding, usage } },
          id,
          effectiveSignal,
          attemptTimeoutMs,
        )
      } catch (error) {
        lastError = error instanceof Error ? error : new Error(String(error))
        log.error('dial.failed peer=%s provider=%j code=%s', id, candidate.entry.ref.name, errorCode(lastError))
        this.deviceFailures.set(id, lastError instanceof DNError ? lastError.code : 'CONNECTION_FAILED')
        this.options.emit({
          type: 'connection-failed',
          deviceId: id,
          endpoint: candidate.endpoint,
          error: {
            code: lastError instanceof DNError ? lastError.code : 'CONNECTION_FAILED',
            message: lastError.message,
          },
          retryable: this.isTransientDialError(lastError),
        })
        if (signal?.aborted || options.signal?.aborted || this.options.signal.aborted) {
          throw new DNError('CANCELLED', 'Dial was cancelled', { cause: error })
        }
        if (!this.isTransientDialError(lastError)) throw lastError
      }
    }
    throw lastError
  }

  private countRemainingCandidates(
    candidates: readonly ConnectionCandidate[],
    index: number,
  ): { remainingDistinctTiers: number; remainingSameTier: number } {
    const currentName = candidates[index]!.entry.ref.name
    const distinctOtherTiers = new Set<string>()
    let remainingSameTier = 0
    for (let i = index + 1; i < candidates.length; i++) {
      const name = candidates[i]!.entry.ref.name
      if (name === currentName) {
        remainingSameTier += 1
      } else {
        distinctOtherTiers.add(name)
      }
    }
    return {
      remainingDistinctTiers: distinctOtherTiers.size,
      remainingSameTier,
    }
  }

  private computeTierBudgetMs(remainingMs: number, remainingDistinctTiers: number): number {
    const budget = Math.max(1, remainingMs)
    if (remainingDistinctTiers <= 0) return budget
    const desiredReserve = remainingDistinctTiers * MIN_FALLBACK_TIER_RESERVE_MS
    const fairReserve = Math.floor((budget * remainingDistinctTiers) / (remainingDistinctTiers + 1))
    const reserve = Math.min(desiredReserve, fairReserve)
    return Math.max(1, budget - reserve)
  }

  private computeCandidateTimeoutMs(
    remainingMs: number,
    provider: C.DNTransportProvider,
    remainingDistinctTiers: number,
    remainingSameTier = 0,
  ): number {
    const tierBudget = this.computeTierBudgetMs(remainingMs, remainingDistinctTiers)
    let sameTierReserve = 0
    if (remainingSameTier > 0) {
      const desiredSameReserve = remainingSameTier * MIN_SAME_TIER_RESERVE_MS
      const fairSameReserve = Math.floor((tierBudget * remainingSameTier) / (remainingSameTier + 1))
      sameTierReserve = Math.min(desiredSameReserve, fairSameReserve)
    }
    const candidateBudget = Math.max(1, tierBudget - sameTierReserve)
    const providerTimeoutMs = this.getProviderDialTimeoutMs(provider)
    return providerTimeoutMs !== undefined
      ? Math.max(1, Math.min(candidateBudget, providerTimeoutMs))
      : candidateBudget
  }

  private getProviderDialTimeoutMs(provider: C.DNTransportProvider): number | undefined {
    const value = provider.dialTimeoutMs
    if (typeof value === 'number' && Number.isFinite(value) && value > 0) {
      return Math.floor(value)
    }
    return undefined
  }

  private async dialCandidate(candidate: ConnectionCandidate, id: C.DeviceId, signal: AbortSignal, attemptTimeoutMs: number, provisional = false): Promise<DNManagedConnection> {
    if (this.activeDials >= this.options.limits.maxConcurrentDials) throw new DNError('RESOURCE_LIMIT', 'Concurrent dial limit exceeded')
    this.activeDials += 1
    const timeoutMs = Math.max(1, Math.floor(attemptTimeoutMs))
    log.info('dial.start peer=%s provider=%j group=%j usage=%s timeoutMs=%d', id, candidate.entry.ref.name, candidate.binding.group, candidate.binding.usage, timeoutMs)
    const attemptController = new AbortController()
    let attemptTimedOut = false
    const onParentAbort = () => attemptController.abort()
    if (signal.aborted) {
      attemptController.abort()
    } else {
      signal.addEventListener('abort', onParentAbort, { once: true })
    }
    const attemptTimer = setTimeout(() => {
      attemptTimedOut = true
      attemptController.abort()
    }, timeoutMs)
    try {
      let carrier: C.DNTransportConnection
      try {
        const dialPromise = candidate.entry.provider.dial(candidate.endpoint, {
          signal: attemptController.signal,
          timeoutMs,
          localIdentity: this.options.identity.getIdentity(),
          expectedPeer: id,
          binding: candidate.binding,
        })
        carrier = await this.withTimeout(dialPromise, Date.now() + timeoutMs, signal, (late) => late.abort(new Error('Dial completed after timeout')))
      } catch (error) {
        attemptController.abort()
        if (attemptTimedOut && !signal.aborted && !this.options.signal.aborted && !this.stopped) {
          throw new DNError('CONNECT_TIMEOUT', `Dial timed out after ${timeoutMs}ms on provider ${candidate.entry.ref.name}`, { cause: error })
        }
        throw error
      } finally {
        clearTimeout(attemptTimer)
      }
      if (this.stopped || this.options.signal.aborted || signal.aborted || !this.options.providers.isCurrent(candidate.entry.ref)) {
        carrier.abort(new Error('Transport provider is no longer active'))
        throw new DNError(signal.aborted ? 'CANCELLED' : 'PROVIDER_UNAVAILABLE', 'Dial completed after its owner stopped')
      }
      return await this.admit(candidate.entry, carrier, 'outbound', signal, { deviceId: id, binding: candidate.binding }, provisional)
    } finally {
      clearTimeout(attemptTimer)
      signal.removeEventListener('abort', onParentAbort)
      this.activeDials -= 1
    }
  }

  private async admit(entry: TransportEntry, carrier: C.DNTransportConnection, direction: C.Direction, signal: AbortSignal, expected?: ConnectionExpectation, provisional = false): Promise<DNManagedConnection> {
    const key = `${entry.ref.kind}:${entry.ref.name}:${entry.ref.generation}:${carrier.id}`
    const existing = this.carrierAdmissions.get(key)
    if (existing) {
      if (existing.carrier !== carrier) {
        carrier.abort(new Error('Transport connection id is already in use'))
        throw new DNError('CONNECTION_FAILED', 'Transport connection id is already in use')
      }
      return existing.result
    }
    const result = this.admitCarrier(entry, carrier, direction, signal, expected, provisional)
    this.carrierAdmissions.set(key, { carrier, result })
    try {
      const connection = await result
      void connection.closed.then(() => {
        if (this.carrierAdmissions.get(key)?.result === result) this.carrierAdmissions.delete(key)
      })
      return connection
    } catch (error) {
      if (this.carrierAdmissions.get(key)?.result === result) this.carrierAdmissions.delete(key)
      throw error
    }
  }

  private async admitCarrier(entry: TransportEntry, carrier: C.DNTransportConnection, direction: C.Direction, signal: AbortSignal, expected?: ConnectionExpectation, provisional = false): Promise<DNManagedConnection> {
    if (!this.options.providers.isCurrent(entry.ref)) {
      throw new DNError('PROVIDER_UNAVAILABLE', 'Transport provider is no longer active')
    }
    try {
      this.options.identity.validateIdentity(carrier.remoteIdentity)
    } catch (error) {
      const failure = error instanceof DNError && error.code === 'IDENTITY_MISMATCH'
        ? error
        : new DNError('IDENTITY_MISMATCH', 'Authenticated identity is invalid', { cause: error })
      throw failure
    }
    try {
      this.validateBinding(carrier.binding)
      if (carrier.binding.usage === 'shared' && !carrier.capabilities.multiplex) throw new DNError('CONNECTION_POLICY_UNSUPPORTED', 'Carrier does not support shared connections')
      if (carrier.binding.usage === 'dedicated' && !carrier.capabilities.dedicated) throw new DNError('CONNECTION_POLICY_UNSUPPORTED', 'Carrier does not support dedicated connections')
      const route = this.options.groups[carrier.binding.group]
      if (route?.transports && !route.transports.includes(entry.ref.name)) throw new DNError('BINDING_REJECTED', 'Connection transport is not allowed for this group')
    } catch (error) {
      throw error
    }
    if (this.connections.size + this.pendingConnectionCount() >= this.options.limits.maxConnections) {
      throw new DNError('RESOURCE_LIMIT', 'Connection limit exceeded')
    }
    const pendingForDevice = this.pendingConnections.get(carrier.remoteIdentity.id) ?? 0
    const currentForDevice = [...this.connections.values()].filter((connection) => connection.peer.id === carrier.remoteIdentity.id && connection.state !== 'closed').length
    if (currentForDevice + pendingForDevice >= this.options.limits.maxConnectionsPerDevice) {
      throw new DNError('RESOURCE_LIMIT', 'Per-device connection limit exceeded')
    }
    const groupKey = `${carrier.remoteIdentity.id}:${carrier.binding.group}`
    const currentGroups = new Set([...this.connections.values()].filter((connection) => connection.peer.id === carrier.remoteIdentity.id).map((connection) => connection.binding.group))
    const pendingGroups = this.pendingGroupNames(carrier.remoteIdentity.id)
    const knownGroups = new Set([...currentGroups, ...pendingGroups])
    if (!knownGroups.has(carrier.binding.group) && knownGroups.size >= this.options.limits.maxGroupsPerDevice) {
      throw new DNError('RESOURCE_LIMIT', 'Per-device group limit exceeded')
    }
    if (expected) {
      try {
        this.options.identity.assertExpected(carrier.remoteIdentity, expected.deviceId, this.options.directory.get(expected.deviceId)?.publicKey)
        if (carrier.binding.group !== expected.binding.group || carrier.binding.usage !== expected.binding.usage) throw new DNError('BINDING_REJECTED', 'Connection binding does not match the request')
      } catch (error) {
        carrier.abort(error instanceof Error ? error : new Error(String(error)))
        throw error
      }
    }
    this.pendingConnections.set(carrier.remoteIdentity.id, pendingForDevice + 1)
    this.pendingGroups.set(groupKey, (this.pendingGroups.get(groupKey) ?? 0) + 1)
    const connection = new DNManagedConnection(`${entry.ref.name}:${Date.now()}:${Math.random().toString(36).slice(2)}`, entry, carrier, direction, this.options.limits, () => this.reserveChannelBudget())
    this.pendingManagedConnections.add(connection)
    const removeHandler = carrier.onChannel((request) => this.openInbound(connection, request))
    const removePathListener = carrier.onPathChange?.(() => {
      if (connection.state === 'connected') {
        this.options.emit({ type: 'connection-path-updated', connection: connection.snapshot() })
      }
    })
    void connection.closed.then((reason) => {
      removeHandler()
      removePathListener?.()
      this.onConnectionClosed(connection, reason)
    })
    try {
      const grant = await this.options.trust.authorize(connection.peer, {
        direction,
        transportType: entry.provider.type,
        providerName: entry.ref.name,
        group: connection.binding.group,
      }, direction === 'inbound' ? connection.signal : signal)
      if (this.stopped || this.options.signal.aborted || signal.aborted || connection.signal.aborted) {
        const failure = new DNError('CANCELLED', 'Connection admission was cancelled')
        this.finishAdmission(connection, failure, direction)
        throw failure
      }
      if (!this.options.providers.isCurrent(entry.ref)) {
        const failure = new DNError('PROVIDER_UNAVAILABLE', 'Transport provider is no longer active')
        this.finishAdmission(connection, failure, direction)
        throw failure
      }
      connection.setAuthorization(grant)
      connection.markConnected()
      if (!provisional) {
        this.connections.set(connection.id, connection)
        log.info('connection.opened id=%s peer=%s provider=%j direction=%s group=%j usage=%s', connection.id, connection.peer.id, entry.ref.name, direction, connection.binding.group, connection.binding.usage)
        this.markReconnectActive(connection)
        this.options.emit({ type: 'connection-opened', connection: connection.snapshot() })
        this.scheduleTrustRefresh(connection)
      }
      return connection
    } catch (error) {
      this.finishAdmission(connection, error instanceof Error ? error : new Error(String(error)), direction)
      throw error
    } finally {
      this.pendingManagedConnections.delete(connection)
      this.decrementPending(this.pendingConnections, carrier.remoteIdentity.id)
      this.decrementPending(this.pendingGroups, groupKey)
    }
  }

  private finishAdmission(connection: DNManagedConnection, error: Error, direction: C.Direction): void {
    log.error('admission.failed id=%s direction=%s code=%s', connection.id, direction, errorCode(error))
    if (direction === 'inbound') {
      // The transport owns the inbound handshake response. It must be able to
      // send the sanitized rejection before it closes the carrier. Calling
      // finish here removes the transport's stream handler too early and the
      // remote peer observes EOF instead of the actual DNError code.
      connection.rejectAdmission(error)
      return
    }
    connection.abort(error)
  }

  private async openInbound(connection: DNManagedConnection, request: C.DNInboundChannel): Promise<void> {
    log.debug('channel.inbound id=%s protocol=%j', connection.id, request.protocol)
    try {
      await connection.waitForAdmission({ signal: request.signal, timeoutMs: this.options.limits.admissionTimeoutMs })
    } catch (error) {
      return request.reject({ code: 'CONNECTION_FAILED', message: error instanceof Error ? error.message : String(error) })
    }
    if (!connection.authorization || !this.options.trust.isCurrent(connection.authorization)) {
      return request.reject({ code: 'TRUST_EXPIRED', message: 'Connection trust is no longer current' })
    }
    const entry = this.options.protocols.lookup(request.protocol)
    if (!entry) { log.error('channel.reject id=%s code=PROTOCOL_UNSUPPORTED', connection.id); return request.reject({ code: 'PROTOCOL_UNSUPPORTED', message: 'Protocol is not registered' }) }
    if (!connection.canReserve('inbound')) return request.reject({ code: 'RESOURCE_LIMIT', message: 'DNChannel limit exceeded' })
    const slot = connection.reserve('inbound')
    let byteChannel: C.DNChannelIO
    try {
      byteChannel = await request.accept()
    } catch (error) {
      slot.release()
      await request.reject({ code: 'CHANNEL_REJECTED', message: error instanceof Error ? error.message : String(error) }).catch(() => {})
      return
    }
    if (connection.state === 'closed' || request.signal.aborted || !this.options.protocols.isCurrent(entry) || !connection.authorization || !this.options.trust.isCurrent(connection.authorization)) {
      byteChannel.destroy()
      slot.release()
      return
    }
    try {
      const channelController = new AbortController()
      const channel = this.wrapChannel({ connection, slot }, byteChannel, request.protocol, channelController.signal)
      void channel.closed.then(() => channelController.abort(), () => channelController.abort())
      connection.attach(slot, channel)
      this.options.protocols.attach(entry, channel)
      this.options.protocols.dispatch(entry, channel, { peer: connection.peer, signal: channelController.signal })
      log.info('channel.opened id=%s connection=%s protocol=%j', channel.id, channel.connectionId, channel.protocol)
      this.options.emit({ type: 'channel-opened', channel: channel.snapshot() })
    } catch (error) {
      byteChannel.destroy()
      slot.release()
    }
  }

  private wrapChannel(lease: ChannelLease, byteChannel: C.DNChannelIO, protocol: C.ProtocolId, signal?: AbortSignal): DNManagedChannel {
    const id = `${lease.connection.id}/channel/${Math.random().toString(36).slice(2)}`
    let channel: DNManagedChannel | undefined
    channel = new DNManagedChannel(byteChannel, {
      id,
      deviceId: lease.connection.peer.id,
      connectionId: lease.connection.id,
      protocol,
      group: lease.connection.binding.group,
      direction: lease.slot.direction,
      openedAt: Date.now(),
      signal: signal ?? lease.connection.signal,
      closeTimeoutMs: this.options.limits.closeTimeoutMs,
      maxPendingWriteBytes: this.options.limits.maxPendingWriteBytesPerChannel,
      maxReadBufferBytes: this.options.limits.maxReadBufferBytesPerChannel,
      assertUsable: () => {
        if (lease.connection.state === 'closed') throw new DNError('CONNECTION_LOST', 'Connection is closed')
        if (!this.options.trust.isCurrent(lease.connection.authorization!)) throw new DNError('TRUST_EXPIRED', 'Trust authorization is no longer current')
        if (signal?.aborted) throw new DNError('CANCELLED', 'DNChannel operation was cancelled')
      },
      reserveWriteBytes: (bytes) => this.reserveWriteBytes(bytes),
      reserveReadBytes: (bytes) => this.reserveReadBytes(bytes),
      onClosed: (reason) => {
        if (channel) this.options.emit({ type: 'channel-closed', channel: channel.snapshot(), reason })
        if (lease.connection.binding.usage === 'dedicated') void lease.connection.close()
      },
    })
    return channel
  }

  private scheduleTrustRefresh(connection: DNManagedConnection): void {
    const expiresAt = connection.authorization?.expiresAt
    if (expiresAt === undefined) return
    const old = this.refreshTimers.get(connection.id)
    if (old) clearTimeout(old)
    const remaining = expiresAt - Date.now()
    if (remaining <= 100) {
      this.refreshTimers.delete(connection.id)
      return
    }
    const delay = Math.max(100, Math.min(remaining - 100, Math.floor(remaining * 0.8)))
    this.refreshTimers.set(connection.id, setTimeout(() => {
      void this.revalidate(connection.peer.id)
    }, delay))
  }
  private reserveChannelBudget(): () => void {
    if (this.activeChannelSlots >= this.options.limits.maxChannels) throw new DNError('RESOURCE_LIMIT', 'DNChannel limit exceeded')
    this.activeChannelSlots += 1
    let released = false
    return () => { if (!released) { released = true; this.activeChannelSlots -= 1 } }
  }
  private reserveWriteBytes(bytes: number): () => void {
    if (bytes < 0 || this.pendingWriteBytes + bytes > this.options.limits.maxPendingWriteBytesTotal) throw new DNError('RESOURCE_LIMIT', 'Total pending write limit exceeded')
    this.pendingWriteBytes += bytes
    let released = false
    return () => { if (!released) { released = true; this.pendingWriteBytes -= bytes } }
  }
  private reserveReadBytes(bytes: number): () => void {
    if (bytes < 0 || this.pendingReadBytes + bytes > this.options.limits.maxReadBufferBytesTotal) throw new DNError('RESOURCE_LIMIT', 'Total read buffer limit exceeded')
    this.pendingReadBytes += bytes
    let released = false
    return () => { if (!released) { released = true; this.pendingReadBytes -= bytes } }
  }
  private onConnectionClosed(connection: DNManagedConnection, reason: C.CloseInfo): void {
    const wasRegistered = this.connections.get(connection.id) === connection
    if (wasRegistered) this.connections.delete(connection.id)
    const timer = this.refreshTimers.get(connection.id)
    if (timer) clearTimeout(timer)
    this.refreshTimers.delete(connection.id)
    if (connection.suppressCloseEvent || !wasRegistered) return
    log.info('connection.closed id=%s peer=%s kind=%s code=%s', connection.id, connection.peer.id, reason.kind, reason.kind === 'aborted' ? reason.error.code : '-')
    this.options.emit({ type: 'connection-closed', connection: connection.snapshot(), reason })
    if (reason.kind === 'aborted') {
      if (reason.error.code === 'TRUST_EXPIRED' || reason.error.code === 'TRUST_DENIED') {
        this.clearReconnectRequests(connection.peer.id, connection.binding.group)
      } else {
        this.scheduleReconnect(connection.peer.id, connection.binding.group, connection.entry.ref.name)
      }
    }
  }

  private markReconnectActive(connection: DNManagedConnection): void {
    const request = this.reconnectRequests.get(this.reconnectKey(connection.peer.id, connection.binding.group))
    if (!request) return
    if (request.timer) clearTimeout(request.timer)
    request.timer = undefined
    request.attempts = 0
  }

  private rememberReconnect(id: C.DeviceId, options: NormalizedChannelOptions): void {
    if (!this.options.reconnect?.enabled) return
    const key = this.reconnectKey(id, options.group)
    const previous = this.reconnectRequests.get(key)
    if (previous?.timer) clearTimeout(previous.timer)
    this.reconnectRequests.set(key, {
      deviceId: id,
      group: options.group,
      ...(options.transport === undefined ? {} : { transport: options.transport }),
      attempts: 0,
      running: false,
    })
  }

  private clearReconnectRequests(id: C.DeviceId, group?: string): void {
    for (const [key, request] of this.reconnectRequests) {
      if (request.deviceId !== id) continue
      if (group !== undefined && request.group !== group) continue
      if (request.timer) clearTimeout(request.timer)
      this.reconnectRequests.delete(key)
    }
  }

  private scheduleReconnect(id: C.DeviceId, group: string, transport: string): void {
    const config = this.options.reconnect
    if (!config?.enabled || this.stopped) return
    const request = this.reconnectRequests.get(this.reconnectKey(id, group))
    if (!request || (request.transport !== undefined && request.transport !== transport) || request.timer || request.running) return
    if (this.findReusableConnection(id, {
      policy: 'auto',
      group,
      ...(request.transport === undefined ? {} : { transport: request.transport }),
      deadline: Date.now() + this.options.limits.dialTimeoutMs,
    }, false)) return
    const maxAttempts = config.maxAttempts === undefined ? Number.POSITIVE_INFINITY : Math.max(0, Math.floor(config.maxAttempts))
    if (request.attempts >= maxAttempts) return
    const initialDelay = Math.max(100, config.initialDelayMs ?? 1_000)
    const maxDelay = Math.max(initialDelay, config.maxDelayMs ?? 15_000)
    const delay = Math.min(maxDelay, initialDelay * (2 ** Math.min(request.attempts, 10)))
    request.timer = setTimeout(() => {
      request.timer = undefined
      void this.runReconnect(request)
    }, delay)
  }

  private async runReconnect(request: { deviceId: C.DeviceId; group: string; transport?: string; attempts: number; timer?: ReturnType<typeof setTimeout>; running: boolean }): Promise<void> {
    if (this.stopped || this.reconnectRequests.get(this.reconnectKey(request.deviceId, request.group)) !== request) return
    request.running = true
    try {
      await this.acquireSharedConnection(request.deviceId, this.normalize({
        group: request.group,
        ...(request.transport === undefined ? {} : { transport: request.transport }),
        timeoutMs: this.options.limits.dialTimeoutMs,
      }))
      request.attempts = 0
    } catch (error) {
      request.attempts += 1
      if (!this.isReconnectableError(error)) {
        this.reconnectRequests.delete(this.reconnectKey(request.deviceId, request.group))
      }
    } finally {
      request.running = false
      if (this.reconnectRequests.get(this.reconnectKey(request.deviceId, request.group)) === request) {
        const connection = this.findReusableConnection(request.deviceId, {
          policy: 'auto',
          group: request.group,
          ...(request.transport === undefined ? {} : { transport: request.transport }),
          deadline: Date.now() + this.options.limits.dialTimeoutMs,
        }, false)
        if (!connection) this.scheduleReconnect(request.deviceId, request.group, request.transport ?? '')
      }
    }
  }

  private reconnectKey(id: C.DeviceId, group: string): string {
    return `${id}|${group}`
  }
  private assertRunning(): void { if (this.stopped || this.options.signal.aborted) throw new DNError('NETWORK_STOPPED', 'Connection manager is stopped') }
  private validateBinding(binding: C.DNConnectionBinding): void {
    if (typeof binding.group !== 'string' || binding.group.length === 0 || binding.group.length > this.options.limits.maxGroupLength) {
      throw new DNError('BINDING_REJECTED', 'Connection group is invalid')
    }
    if (binding.usage !== 'shared' && binding.usage !== 'dedicated') throw new DNError('BINDING_REJECTED', 'Connection usage is invalid')
  }
  private pendingGroupNames(deviceId: C.DeviceId): Set<string> {
    const names = new Set<string>()
    const prefix = `${deviceId}:`
    for (const [key, value] of this.pendingGroups) {
      if (value <= 0 || !key.startsWith(prefix)) continue
      names.add(key.slice(prefix.length))
    }
    return names
  }
  private pendingConnectionCount(): number {
    let count = 0
    for (const value of this.pendingConnections.values()) count += value
    return count
  }
  private decrementPending(map: Map<string, number>, key: string): void {
    const value = map.get(key) ?? 0
    if (value <= 1) map.delete(key)
    else map.set(key, value - 1)
  }
  private async withTimeout<T>(promise: Promise<T>, deadline: number, signal?: AbortSignal, onLate?: (value: T) => void): Promise<T> {
    const remaining = Math.max(1, deadline - Date.now())
    let timer: ReturnType<typeof setTimeout> | undefined
    let abandoned = false
    if (onLate) void promise.then((value) => { if (abandoned) onLate(value) }, () => {})
    let rejectTimeout!: (error: Error) => void
    const onAbort = () => { abandoned = true; rejectTimeout(new DNError('CANCELLED', 'Operation cancelled')) }
    signal?.addEventListener('abort', onAbort, { once: true })
    try {
      return await Promise.race([
        promise,
        new Promise<T>((_, reject) => {
          rejectTimeout = reject
          timer = setTimeout(() => {
            abandoned = true
            reject(new DNError('CONNECT_TIMEOUT', 'Operation timed out'))
          }, remaining)
          if (signal?.aborted) onAbort()
        }),
      ])
    } finally {
      if (timer) clearTimeout(timer)
      signal?.removeEventListener('abort', onAbort)
    }
  }
  private waitForCaller<T>(promise: Promise<T>, signal?: AbortSignal, deadline?: number, onAbandoned?: () => void): Promise<T> {
    if (!signal && deadline === undefined) return promise
    if (signal?.aborted) return Promise.reject(new DNError('CANCELLED', 'Operation cancelled'))
    return new Promise<T>((resolve, reject) => {
      let timer: ReturnType<typeof setTimeout> | undefined
      const onAbort = () => { cleanup(); onAbandoned?.(); reject(new DNError('CANCELLED', 'Operation cancelled')) }
      const onTimeout = () => { cleanup(); onAbandoned?.(); reject(new DNError('CONNECT_TIMEOUT', 'Operation timed out')) }
      const cleanup = () => {
        signal?.removeEventListener('abort', onAbort)
        if (timer) clearTimeout(timer)
      }
      signal?.addEventListener('abort', onAbort, { once: true })
      if (deadline !== undefined) timer = setTimeout(onTimeout, Math.max(1, deadline - Date.now()))
      promise.then((value) => { cleanup(); resolve(value) }, (error) => { cleanup(); reject(error) })
    })
  }
  private isTransientDialError(error: unknown): boolean {
    return !(error instanceof DNError) || error.code === 'CONNECTION_FAILED' || error.code === 'CONNECT_TIMEOUT' || error.code === 'TRANSPORT_UNAVAILABLE'
  }
  private isReconnectableError(error: unknown): boolean {
    return this.isTransientDialError(error) || error instanceof DNError && (error.code === 'DEVICE_NOT_FOUND' || error.code === 'NO_ENDPOINT' || error.code === 'PROVIDER_UNAVAILABLE' || error.code === 'PROVIDER_FAILED')
  }
}

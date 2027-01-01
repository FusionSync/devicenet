import type { DeviceId, ProtocolId, TransportType, Direction, ConnectionUsage, CloseInfo, DNNetworkFailure, Dispose, DNProviderRegistration, DialOptions, DNReconnectOptions } from './common.js'
import type { DNDevice, DNDeviceState, DNDeviceIdentity, DNDeviceEndpoint, DNDeviceAdvertisement, DNIdentityStore } from './device.js'
import type { DNDiscoveryProvider, DNManualDiscovery } from './discovery.js'
import type { DNTrustProvider, DNLocalTrust } from './trust.js'
import type { DNTransportProvider } from './transport.js'
import type { DNChannel, DNChannelOptions, DNChannelInfo, DNChannelHandler } from './channel.js'

export interface DNConnectionInfo {
  readonly id: string
  readonly deviceId: DeviceId
  readonly transport: string // local instance name
  readonly transportType: TransportType
  readonly direction: Direction
  readonly state: 'pending' | 'connected' | 'closing' | 'closed'
  readonly usage: ConnectionUsage | 'pending'
  readonly group?: string
  readonly trustExpiresAt?: number
  readonly path?: DNConnectionPathInfo
}
export type DNPathRoute = 'lan_tcp' | 'webrtc_direct' | 'webrtc_turn' | 'circuit_relay' | 'derp' | 'unknown'
export interface DNConnectionPathInfo {
  readonly kind: 'direct' | 'relay' | 'unknown'
  readonly mechanism?: 'tcp' | 'webrtc' | 'circuit-relay' | 'derp' | string
  readonly route?: DNPathRoute
  readonly localCandidateType?: string
  readonly remoteCandidateType?: string
  readonly relayUrl?: string
  readonly rttMs?: number
}
export type DNIdentityProofBindingValue = string | number | boolean | null
export interface DNIdentityProofInput {
  readonly purpose: string
  readonly nonce: string
  readonly expiresAt: number
  readonly binding?: Readonly<Record<string, DNIdentityProofBindingValue>>
}
export interface DNIdentityProof {
  readonly version: 1
  readonly deviceId: DeviceId
  readonly publicKey: string
  readonly purpose: string
  readonly nonce: string
  readonly expiresAt: number
  readonly binding: Readonly<Record<string, DNIdentityProofBindingValue>>
  readonly signature: string
}
export interface DNDisconnectOptions {
  readonly group?: string
  readonly force?: boolean
  readonly reason?: string
}
export type DNNetworkEvent =
  | { readonly type: 'device-updated'; readonly device: DNDevice }
  | { readonly type: 'device-removed'; readonly deviceId: DeviceId }
  | { readonly type: 'local-endpoints-updated'; readonly endpoints: readonly DNDeviceEndpoint[] }
  | { readonly type: 'connection-opened'; readonly connection: DNConnectionInfo }
  | { readonly type: 'connection-path-updated'; readonly connection: DNConnectionInfo }
  | { readonly type: 'connection-closed'; readonly connection: DNConnectionInfo; readonly reason: CloseInfo }
  | { readonly type: 'channel-opened'; readonly channel: DNChannelInfo }
  | { readonly type: 'channel-closed'; readonly channel: DNChannelInfo; readonly reason: CloseInfo }
  | { readonly type: 'trust-changed'; readonly deviceId: DeviceId }
  | { readonly type: 'provider-error'; readonly provider: string; readonly error: DNNetworkFailure }
  | { readonly type: 'connection-failed'; readonly deviceId: DeviceId; readonly endpoint?: DNDeviceEndpoint;
      readonly error: DNNetworkFailure; readonly retryable: boolean }
export interface DNDeviceNetwork {
  readonly ready: Promise<void>
  readonly localIdentity: DNDeviceIdentity
  listDevices(): readonly DNDevice[]
  getDevice(id: DeviceId): DNDevice | undefined
  getLocalEndpoints(): readonly DNDeviceEndpoint[]
  getConnections(deviceId?: DeviceId): readonly DNConnectionInfo[]
  getChannels(deviceId?: DeviceId): readonly DNChannelInfo[]
  getDeviceState(deviceId: DeviceId): DNDeviceState
  openChannel(deviceId: DeviceId, protocol: ProtocolId, options?: DNChannelOptions): Promise<DNChannel>
  handle(protocol: ProtocolId, handler: DNChannelHandler): Dispose
  registerDiscovery(provider: DNDiscoveryProvider): DNProviderRegistration
  registerTrust(provider: DNTrustProvider): DNProviderRegistration
  registerTransport(provider: DNTransportProvider): DNProviderRegistration
  subscribe(listener: (event: DNNetworkEvent) => void): Dispose
}
export interface DNConnectOptions extends DialOptions {
  readonly group?: string
  readonly transport?: string
}
export interface DNUpgradeConnectionOptions {
  readonly group?: string
  readonly transportOrder?: readonly string[]
  readonly timeoutMs?: number
}
export interface DNUpgradeConnectionResult {
  readonly upgraded: boolean
  readonly reason: 'upgraded' | 'already_direct' | 'no_active_connection' | 'direct_unavailable' | 'probe_still_relay' | 'failed'
  readonly previousConnectionId?: string
  readonly connection?: DNConnectionInfo
  readonly error?: string
}
export interface DNRuntime extends DNDeviceNetwork {
  /** Real facade with only DNDeviceNetwork operations. Do not merely cast runtime as DNDeviceNetwork. */
  readonly api: DNDeviceNetwork
  start(): Promise<void>
  stop(): Promise<void>
  connect(deviceId: DeviceId, options?: DNConnectOptions): Promise<DNConnectionInfo>
  upgradeConnection(deviceId: DeviceId, options?: DNUpgradeConnectionOptions): Promise<DNUpgradeConnectionResult>
  disconnect(deviceId: DeviceId, options?: DNDisconnectOptions): Promise<void>
  signProof(input: DNIdentityProofInput): Promise<DNIdentityProof>
  revalidateTrust(deviceId?: DeviceId): Promise<void>
  addDevice(device: DNDeviceAdvertisement): void
  removeDevice(deviceId: DeviceId): void
  trust(deviceId: DeviceId, publicKey?: Uint8Array): Promise<void>
  revokeTrust(deviceId: DeviceId): Promise<void>
}
export interface DNGroupRoute {
  readonly transports?: readonly string[] // allowed local Provider names
  readonly transportOrder?: readonly string[] // preferred local Provider names
}
export interface DNNetworkLimits {
  readonly maxConnections: number
  readonly maxConnectionsPerDevice: number
  readonly maxPendingAdmissions: number
  readonly maxConcurrentDials: number
  readonly maxChannelsPerConnection: number
  readonly maxChannels: number
  readonly maxGroupsPerDevice: number
  readonly maxPendingWriteBytesPerChannel: number
  readonly maxPendingWriteBytesTotal: number
  readonly maxReadBufferBytesPerChannel: number
  readonly maxReadBufferBytesTotal: number // Core-owned queues; Provider caps its own buffers separately
  readonly maxDirectoryEntries: number
  readonly maxEndpointsPerDevice: number
  readonly maxProtocolLength: number
  readonly maxGroupLength: number
  readonly dialTimeoutMs: number
  readonly admissionTimeoutMs: number
  readonly openChannelTimeoutMs: number
  readonly closeTimeoutMs: number
  readonly trustTimeoutMs: number
}
export interface DNCoreOptions {
  readonly identityStore: DNIdentityStore
  readonly groups?: Readonly<Record<string, DNGroupRoute>>
  readonly reconnect?: DNReconnectOptions
  readonly limits?: Partial<DNNetworkLimits>
  /** Optional same-instance management targets; must also be registered via the ordinary APIs. */
  readonly manualDiscovery?: DNManualDiscovery
  readonly localTrust?: DNLocalTrust
}

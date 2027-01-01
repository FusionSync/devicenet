export type * from './contracts/index.js'
export { DNError, DNNotImplementedError } from './errors.js'
export { createDeviceNetwork } from './create.js'
export { createMessageChannel, textCodec, jsonCodec } from './message.js'
export {
  DNDerpTransportProvider,
  DEFAULT_DERP_TRANSPORT_NAME,
  DEFAULT_DERP_TRANSPORT_TYPE,
  formatDerpEndpointUrl,
  parseDerpEndpointAddress,
  type DNDerpConfigUpdate,
  type DNDerpEndpointAddress,
  type DNDerpTransportProviderOptions,
} from './builtins/transport/derp/index.js'
// Core keeps zero eager dependency on libp2p, werift, or mDNS stacks.

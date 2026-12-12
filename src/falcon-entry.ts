/** `@taocan/bittensor-post-quantum/falcon`: Falcon-512 and Falcon-1024 only. */
export type { SignOptions } from './extrinsic.js'
export * from './falcon.js'
export { setFalconWasm } from './falcon-wasm.js'
export type { FalconWasmSource } from './falcon-wasm.js'
export { masterFromMnemonic, newMnemonic, rejectsLegacyPublicKeys } from './mldsa.js'
export { falconAccount, signFalconExtrinsic as signExtrinsic, signFalconExtrinsic } from './polkadot-falcon.js'
export type { FalconAccount, FalconAccountOptions } from './polkadot-falcon.js'

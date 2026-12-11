/**
 * `@taocan/bittensor-post-quantum/mldsa`: ML-DSA-65 only. Nothing here imports Falcon,
 * so the Falcon WASM module is never part of a bundle built from this entry point.
 * The names are the ones `@taocan/bittensor-mldsa` 0.1 exported.
 */
export type { SignOptions } from './extrinsic.js'
export * from './mldsa.js'
export { mldsaAccount, signMldsaExtrinsic as signExtrinsic, signMldsaExtrinsic } from './polkadot-mldsa.js'
export type { MldsaAccount } from './polkadot-mldsa.js'

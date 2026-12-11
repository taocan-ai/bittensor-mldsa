/** Everything: both schemes. `/mldsa` and `/falcon` are the single-scheme entry points. */
export * from './falcon.js'
export { setFalconWasm } from './falcon-wasm.js'
export type { FalconWasmSource } from './falcon-wasm.js'
export * from './mldsa.js'
export { falconAccount, mldsaAccount, signExtrinsic, signFalconExtrinsic, signMldsaExtrinsic, signWithProof } from './polkadot.js'
export type { FalconAccount, FalconAccountOptions, MldsaAccount, SignOptions } from './polkadot.js'

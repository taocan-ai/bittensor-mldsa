/**
 * Sign Bittensor extrinsics with a post-quantum account of either scheme (ML-DSA-65
 * fixed-key profile 5, or Falcon-512/1024 profiles 6 to 9) using @polkadot/api.
 * See extrinsic.ts for the wire shape. Code that only ever uses one scheme can import
 * the `/mldsa` or `/falcon` entry point instead, which leaves the other scheme (and,
 * for ML-DSA, the Falcon WASM module) out of its bundle.
 */
import type { ApiPromise } from '@polkadot/api'
import type { SubmittableExtrinsic } from '@polkadot/api/types'
import type { SignOptions } from './extrinsic.js'
import { signFalconExtrinsic } from './polkadot-falcon.js'
import type { FalconAccount } from './polkadot-falcon.js'
import { signMldsaExtrinsic } from './polkadot-mldsa.js'
import type { MldsaAccount } from './polkadot-mldsa.js'

export { signWithProof } from './extrinsic.js'
export type { SignOptions } from './extrinsic.js'
export { falconAccount, signFalconExtrinsic } from './polkadot-falcon.js'
export type { FalconAccount, FalconAccountOptions } from './polkadot-falcon.js'
export { mldsaAccount, signMldsaExtrinsic } from './polkadot-mldsa.js'
export type { MldsaAccount } from './polkadot-mldsa.js'

/**
 * Sign `tx` (e.g. `api.tx.balances.transferKeepAlive(...)`) and return the signed
 * extrinsic hex, ready for `api.rpc.author.submitExtrinsic` or `submitAndWatchExtrinsic`.
 */
export function signExtrinsic(api: ApiPromise, account: MldsaAccount | FalconAccount, tx: SubmittableExtrinsic<'promise'>, opts: SignOptions = {}): Promise<`0x${string}`> {
  return 'profile' in account.key
    ? signFalconExtrinsic(api, account as FalconAccount, tx, opts)
    : signMldsaExtrinsic(api, account as MldsaAccount, tx, opts)
}

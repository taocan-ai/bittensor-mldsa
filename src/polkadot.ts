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
 * Takes an ML-DSA or a Falcon account. Do not use `tx.signAndSend`: the post-quantum
 * proof must travel as `MultiAddress::Raw`, which this function builds.
 *
 * @example
 * ```ts
 * import { ApiPromise, WsProvider } from '@polkadot/api'
 * import { mldsaAccount, signExtrinsic } from '@taocan/bittensor-post-quantum'
 *
 * const api = await ApiPromise.create({ provider: new WsProvider('wss://entrypoint-finney.opentensor.ai:443') })
 * const account = mldsaAccount(mnemonic)
 * const hex = await signExtrinsic(api, account, api.tx.balances.transferKeepAlive(dest, 1_000_000n))
 * const hash = await api.rpc.author.submitExtrinsic(hex)
 * ```
 */
export function signExtrinsic(api: ApiPromise, account: MldsaAccount | FalconAccount, tx: SubmittableExtrinsic<'promise'>, opts: SignOptions = {}): Promise<`0x${string}`> {
  return 'profile' in account.key
    ? signFalconExtrinsic(api, account as FalconAccount, tx, opts)
    : signMldsaExtrinsic(api, account as MldsaAccount, tx, opts)
}

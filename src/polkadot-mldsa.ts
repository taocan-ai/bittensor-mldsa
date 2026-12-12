/** ML-DSA-65 (fixed-key profile 5) accounts and extrinsic signing with @polkadot/api. */
import type { ApiPromise } from '@polkadot/api'
import type { SubmittableExtrinsic } from '@polkadot/api/types'
import { encodeAddress } from '@polkadot/util-crypto'
import { signWithProof } from './extrinsic.js'
import type { SignOptions } from './extrinsic.js'
import { fixedKey, masterFromMnemonic, signPayload } from './mldsa.js'
import type { FixedKey } from './mldsa.js'

/** An ML-DSA-65 (profile 5) account: its SS58 address and its key. */
export interface MldsaAccount {
  /** SS58 address (prefix 42). */
  address: string
  key: FixedKey
}

/**
 * ML-DSA-65 fixed-key (profile 5) account from a 24-word mnemonic. Synchronous and pure
 * JS. Gives the same address as subtensor's Rust SDK (`bittensor-core`) for the mnemonic.
 *
 * @param ss58Prefix SS58 prefix of `address`, default 42 (Bittensor).
 * @throws if the mnemonic is not a valid 24-word BIP39 phrase.
 * @example
 * ```ts
 * import { mldsaAccount, newMnemonic } from '@taocan/bittensor-post-quantum'
 * const account = mldsaAccount(newMnemonic())
 * console.log(account.address) // 5..., fund this SS58 address
 * ```
 */
export function mldsaAccount(mnemonic: string, ss58Prefix = 42): MldsaAccount {
  const key = fixedKey(masterFromMnemonic(mnemonic))
  return { address: encodeAddress(key.account, ss58Prefix), key }
}

/**
 * Sign `tx` (e.g. `api.tx.balances.transferKeepAlive(...)`) with an ML-DSA-65 account
 * and return the signed extrinsic hex, ready for `api.rpc.author.submitExtrinsic`.
 * Reads the nonce and a recent block from `api`; the era is mortal.
 *
 * @example
 * ```ts
 * const hex = await signMldsaExtrinsic(api, account, api.tx.balances.transferKeepAlive(dest, 1_000_000n))
 * await api.rpc.author.submitExtrinsic(hex)
 * ```
 */
export function signMldsaExtrinsic(api: ApiPromise, account: MldsaAccount, tx: SubmittableExtrinsic<'promise'>, opts: SignOptions = {}): Promise<`0x${string}`> {
  return signWithProof(api, account.address, tx, payload => signPayload(account.key, payload), opts)
}

/** ML-DSA-65 (fixed-key profile 5) accounts and extrinsic signing with @polkadot/api. */
import type { ApiPromise } from '@polkadot/api'
import type { SubmittableExtrinsic } from '@polkadot/api/types'
import { encodeAddress } from '@polkadot/util-crypto'
import { signWithProof } from './extrinsic.js'
import type { SignOptions } from './extrinsic.js'
import { fixedKey, masterFromMnemonic, signPayload } from './mldsa.js'
import type { FixedKey } from './mldsa.js'

export interface MldsaAccount {
  /** SS58 address (prefix 42). */
  address: string
  key: FixedKey
}

export function mldsaAccount(mnemonic: string, ss58Prefix = 42): MldsaAccount {
  const key = fixedKey(masterFromMnemonic(mnemonic))
  return { address: encodeAddress(key.account, ss58Prefix), key }
}

/**
 * Sign `tx` (e.g. `api.tx.balances.transferKeepAlive(...)`) with an ML-DSA-65 account
 * and return the signed extrinsic hex, ready for `api.rpc.author.submitExtrinsic`.
 */
export function signMldsaExtrinsic(api: ApiPromise, account: MldsaAccount, tx: SubmittableExtrinsic<'promise'>, opts: SignOptions = {}): Promise<`0x${string}`> {
  return signWithProof(api, account.address, tx, payload => signPayload(account.key, payload), opts)
}

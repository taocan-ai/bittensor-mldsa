/** Falcon-512/1024 (profiles 6 to 9) accounts and extrinsic signing with @polkadot/api. */
import type { ApiPromise } from '@polkadot/api'
import type { SubmittableExtrinsic } from '@polkadot/api/types'
import { encodeAddress } from '@polkadot/util-crypto'
import { signWithProof } from './extrinsic.js'
import type { SignOptions } from './extrinsic.js'
import { FALCON1024_FIXED, FALCON512_FIXED, falconFixedKey, falconRotatingKey, signFalconPayload } from './falcon.js'
import type { FalconKey, FalconProfile } from './falcon.js'
import { masterFromMnemonic } from './mldsa.js'

/** A Falcon account (profile 6 to 9): its SS58 address and its key. */
export interface FalconAccount {
  /** SS58 address (prefix 42). */
  address: string
  key: FalconKey
}

/** Options of {@link falconAccount}. */
export interface FalconAccountOptions {
  /** Wire profile. Default 7 (Falcon-512, fixed key). 9 is Falcon-1024 fixed; 6 and 8 rotate. */
  profile?: FalconProfile
  /** Rotating profiles only: the authority generation the chain currently holds. Default 0. */
  generation?: bigint
  /** SS58 prefix of `address`. Default 42 (Bittensor). */
  ss58Prefix?: number
}

/**
 * Falcon account from a 24-word mnemonic. Async because the first call loads the
 * Falcon WASM module. The same mnemonic gives a different address for each profile.
 *
 * @throws if the mnemonic is not a valid 24-word BIP39 phrase.
 * @example
 * ```ts
 * import { falconAccount, FALCON1024_FIXED } from '@taocan/bittensor-post-quantum'
 * const account = await falconAccount(mnemonic) // Falcon-512, profile 7
 * const big = await falconAccount(mnemonic, { profile: FALCON1024_FIXED }) // profile 9, another address
 * ```
 */
export async function falconAccount(mnemonic: string, options: FalconAccountOptions = {}): Promise<FalconAccount> {
  const profile = options.profile ?? FALCON512_FIXED
  const master = masterFromMnemonic(mnemonic)
  const key = profile === FALCON512_FIXED || profile === FALCON1024_FIXED
    ? await falconFixedKey(master, profile)
    : await falconRotatingKey(master, profile, options.generation ?? 0n)
  return { address: encodeAddress(key.account, options.ss58Prefix ?? 42), key }
}

/**
 * Sign `tx` with a Falcon account and return the signed extrinsic hex.
 *
 * @example
 * ```ts
 * const hex = await signFalconExtrinsic(api, account, api.tx.balances.transferKeepAlive(dest, 1_000_000n))
 * ```
 */
export function signFalconExtrinsic(api: ApiPromise, account: FalconAccount, tx: SubmittableExtrinsic<'promise'>, opts: SignOptions = {}): Promise<`0x${string}`> {
  return signWithProof(api, account.address, tx, payload => signFalconPayload(account.key, payload), opts)
}

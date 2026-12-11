/**
 * Sign Bittensor extrinsics with a post-quantum account (ML-DSA-65 fixed-key profile 5,
 * or Falcon-512/1024 profiles 6 to 9) using @polkadot/api. The extrinsic is a normal
 * signed-v4 extrinsic except:
 *   - signer    = MultiAddress::Raw(proof): 5367 bytes for ML-DSA-65, 1669 for
 *                 Falcon-512, 3179 for Falcon-1024
 *   - signature = MultiSignature::Ed25519(64 x 0x4d), a fixed carrier with no authority
 * The post-quantum signature covers the full (call, extensions, implicit) payload: no
 * blake2 shortening of payloads over 256 bytes.
 */
import type { ApiPromise } from '@polkadot/api'
import type { SubmittableExtrinsic } from '@polkadot/api/types'
import { u8aConcat, u8aToHex } from '@polkadot/util'
import { encodeAddress } from '@polkadot/util-crypto'
import { FALCON1024_FIXED, FALCON512_FIXED, falconFixedKey, falconRotatingKey, signFalconPayload } from './falcon.js'
import type { FalconKey, FalconProfile } from './falcon.js'
import { CARRIER_SIGNATURE, fixedKey, masterFromMnemonic, signPayload } from './mldsa.js'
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

export interface FalconAccount {
  /** SS58 address (prefix 42). */
  address: string
  key: FalconKey
}

export interface FalconAccountOptions {
  /** Wire profile. Default 7 (Falcon-512, fixed key). 9 is Falcon-1024 fixed; 6 and 8 rotate. */
  profile?: FalconProfile
  /** Rotating profiles only: the authority generation the chain currently holds. Default 0. */
  generation?: bigint
  ss58Prefix?: number
}

/**
 * Falcon account from a 24-word mnemonic. Async because the first call loads the
 * Falcon WASM module. The same mnemonic gives a different address for each profile.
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
 * Sign `tx` (e.g. `api.tx.balances.transferKeepAlive(...)`) and return the signed
 * extrinsic hex, ready for `api.rpc.author.submitExtrinsic` or `submitAndWatchExtrinsic`.
 */
export async function signExtrinsic(api: ApiPromise, account: MldsaAccount | FalconAccount, tx: SubmittableExtrinsic<'promise'>, opts: { tip?: bigint, mortalBlocks?: number } = {}): Promise<`0x${string}`> {
  const nonce = await api.rpc.system.accountNextIndex(account.address)
  const { header, mortalLength } = await api.derive.tx.signingInfo(account.address, nonce.toNumber(), opts.mortalBlocks)
  if (!header)
    throw new Error('could not read the chain head')
  const era = api.registry.createType('ExtrinsicEra', { current: header.number, period: mortalLength })
  const value = {
    method: tx.method.toHex(),
    era: era.toHex(),
    nonce: nonce.toHex(),
    tip: opts.tip ?? 0n,
    specVersion: api.runtimeVersion.specVersion.toHex(),
    transactionVersion: api.runtimeVersion.transactionVersion.toHex(),
    genesisHash: api.genesisHash.toHex(),
    blockHash: header.hash.toHex(),
    mode: 0, // CheckMetadataHash disabled
    version: 4,
  }
  const payload = api.registry.createType('ExtrinsicPayload', value, { version: 4 })
  const bytes = payload.toU8a({ method: true })
  const signer = 'profile' in account.key ? await signFalconPayload(account.key, bytes) : signPayload(account.key, bytes)
  const signed = api.tx(api.createType('Call', tx.method.toU8a()))
  signed.addSignature({ Raw: u8aToHex(signer) } as never, u8aConcat(new Uint8Array([0x00]), CARRIER_SIGNATURE), value as never)
  return signed.toHex()
}

/**
 * Sign Bittensor extrinsics with an ML-DSA-65 (fixed-key, profile 5) account using
 * @polkadot/api. The extrinsic is a normal signed-v4 extrinsic except:
 *   - signer    = MultiAddress::Raw(5367-byte ML-DSA signer address)
 *   - signature = MultiSignature::Ed25519(64 x 0x4d), a fixed carrier with no authority
 * The ML-DSA signature covers the full (call, extensions, implicit) payload: no blake2
 * shortening of payloads over 256 bytes.
 */
import type { ApiPromise } from '@polkadot/api'
import type { SubmittableExtrinsic } from '@polkadot/api/types'
import { u8aConcat, u8aToHex } from '@polkadot/util'
import { encodeAddress } from '@polkadot/util-crypto'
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

/**
 * Sign `tx` (e.g. `api.tx.balances.transferKeepAlive(...)`) and return the signed
 * extrinsic hex, ready for `api.rpc.author.submitExtrinsic` or `submitAndWatchExtrinsic`.
 */
export async function signExtrinsic(api: ApiPromise, account: MldsaAccount, tx: SubmittableExtrinsic<'promise'>, opts: { tip?: bigint, mortalBlocks?: number } = {}): Promise<`0x${string}`> {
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
  const signer = signPayload(account.key, payload.toU8a({ method: true }))
  const signed = api.tx(api.createType('Call', tx.method.toU8a()))
  signed.addSignature({ Raw: u8aToHex(signer) } as never, u8aConcat(new Uint8Array([0x00]), CARRIER_SIGNATURE), value as never)
  return signed.toHex()
}

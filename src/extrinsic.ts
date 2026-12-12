/**
 * The part of extrinsic signing that every post-quantum scheme shares. The extrinsic
 * is a normal signed-v4 extrinsic except:
 *   - signer    = MultiAddress::Raw(proof): 5367 bytes for ML-DSA-65, 1669 for
 *                 Falcon-512, 3179 for Falcon-1024
 *   - signature = MultiSignature::Ed25519(64 x 0x4d), a fixed carrier with no authority
 * The post-quantum signature covers the full (call, extensions, implicit) payload: no
 * blake2 shortening of payloads over 256 bytes.
 *
 * This file imports no signature scheme, so an entry point that uses it pulls in only
 * the scheme it names.
 */
import type { ApiPromise } from '@polkadot/api'
import type { SubmittableExtrinsic } from '@polkadot/api/types'
import { u8aConcat, u8aToHex } from '@polkadot/util'

/** Options for extrinsic signing. */
export interface SignOptions {
  /** Tip in RAO (1 TAO = 1e9 RAO). Default 0. */
  tip?: bigint
  /** Mortality period in blocks. Default: what `api.derive.tx.signingInfo` picks. */
  mortalBlocks?: number
}

/** The 64-byte value in the Ed25519 signature slot. It grants no authority. */
const CARRIER = new Uint8Array(64).fill(0x4D)

/**
 * Build the signing payload of `tx` for `address`, let `prove` turn it into the Raw
 * sender proof, and return the signed extrinsic hex. Low-level: use it only to plug in
 * a custom prover; otherwise call `signExtrinsic`.
 */
export async function signWithProof(api: ApiPromise, address: string, tx: SubmittableExtrinsic<'promise'>, prove: (payload: Uint8Array) => Uint8Array | Promise<Uint8Array>, opts: SignOptions = {}): Promise<`0x${string}`> {
  const nonce = await api.rpc.system.accountNextIndex(address)
  const { header, mortalLength } = await api.derive.tx.signingInfo(address, nonce.toNumber(), opts.mortalBlocks)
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
  const proof = await prove(payload.toU8a({ method: true }))
  const signed = api.tx(api.createType('Call', tx.method.toU8a()))
  signed.addSignature({ Raw: u8aToHex(proof) } as never, u8aConcat(new Uint8Array([0x00]), CARRIER), value as never)
  return signed.toHex()
}

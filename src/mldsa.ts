/**
 * Bittensor fixed-key ML-DSA-65 accounts (profile 5), byte-compatible with:
 *   - runtime verification: RaoFoundation/subtensor primitives/hashed/src/mldsa.rs
 *   - wallet derivation:    RaoFoundation/subtensor sdk/bittensor-core/src/keys/mldsa.rs
 * (main @ 3efc1d78cd9f64f8e27a40cada82669295782f5f, runtime spec 499).
 *
 * Wallet:  24-word BIP39 mnemonic -> master = BIP39 seed[0..32]
 *          key seed(index) = HKDF-SHA512(salt "bittensor/ms/v2/derive", ikm master,
 *                                        info SCALE(u8 2, u8 5, u8 role 0, u64 index), 32 bytes)
 *          the first index in 0..256 whose account can't be read as an Ed25519 or
 *          Ristretto public key is the wallet's key.
 * Account: commitment = SHAKE256("bittensor/ms/v2/key" || [2, 4] || pk, 64)
 *          descriptor = [2, 5] || commitment (66 bytes)
 *          account    = blake2_256("bittensor/ms/v2/account" || descriptor)
 * Signing: header  = account || 2 || 5 || u64le(0) || pk || commitment  (2058 bytes)
 *          message = "bittensor/ms/v2/transaction" || header || payload
 *          signature = ML-DSA-65 pure-mode sign(message, context "bittensor/ms/v2/tx")
 *          signer address = header || signature (5367 bytes), sent as MultiAddress::Raw
 *          with the fixed 64-byte carrier 0x4d.. in the Ed25519 signature slot.
 *
 * Changing anything here changes users' addresses or breaks their signatures.
 */
import { ed25519, ristretto255 } from '@noble/curves/ed25519.js'
import { blake2b } from '@noble/hashes/blake2.js'
import { hkdf } from '@noble/hashes/hkdf.js'
import { sha512 } from '@noble/hashes/sha2.js'
import { shake256 } from '@noble/hashes/sha3.js'
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'
import { mnemonicGenerate, mnemonicToLegacySeed, mnemonicValidate } from '@polkadot/util-crypto'

/** Hashed-account wire version (2). */
export const VERSION = 2
/** Algorithm byte inside the ML-DSA key commitment (4). */
export const ROTATING_ALGORITHM = 4
/** ML-DSA-65 fixed-key profile (5), the "crypto type" subtensor uses for these accounts. */
export const FIXED_ALGORITHM = 5
/** ML-DSA-65 public key length in bytes (1952). */
export const PUBLIC_KEY_LEN = 1952
/** ML-DSA-65 signature length in bytes (3309). */
export const SIGNATURE_LEN = 3309
/** Length of the proof header (account, version, profile, generation, public key, commitment): 2058 bytes. */
export const HEADER_LEN = 2058
/** Length of the whole ML-DSA proof (header plus signature) sent as `MultiAddress::Raw`: 5367 bytes. */
export const SIGNER_ADDRESS_LEN = 5367
/** Key role for transaction signing (0), the only role this package derives. */
export const ROLE_TRANSACTION = 0
/** Upper bound of the derivation index search (256). */
export const KEY_SEARCH_LIMIT = 256

const ascii = (s: string) => new TextEncoder().encode(s)
/** Domain-separation strings of the ML-DSA scheme (`bittensor/ms/v2/...`). */
export const DERIVATION_SALT = ascii('bittensor/ms/v2/derive')
export const KEY_DOMAIN = ascii('bittensor/ms/v2/key')
export const ACCOUNT_DOMAIN = ascii('bittensor/ms/v2/account')
export const TRANSACTION_DOMAIN = ascii('bittensor/ms/v2/transaction')
export const TRANSACTION_CONTEXT = ascii('bittensor/ms/v2/tx')
/** Fixed 64-byte 0x4d value placed in the Ed25519 signature slot. It grants no authority. */
export const CARRIER_SIGNATURE = new Uint8Array(64).fill(0x4D)

function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  let o = 0
  for (const p of parts) {
    out.set(p, o)
    o += p.length
  }
  return out
}

function u64le(v: bigint): Uint8Array {
  const b = new Uint8Array(8)
  new DataView(b.buffer).setBigUint64(0, v, true)
  return b
}

/**
 * New random 24-word BIP39 mnemonic (256 bits). Post-quantum wallets require 24 words;
 * 12-word mnemonics are rejected everywhere in this package. Keep it secret.
 *
 * @example
 * ```ts
 * import { mldsaAccount, newMnemonic } from '@taocan/bittensor-post-quantum'
 * const account = mldsaAccount(newMnemonic())
 * ```
 */
export function newMnemonic(): string {
  return mnemonicGenerate(24)
}

/**
 * Master seed: the first 32 bytes of the BIP39 seed of a 24-word mnemonic, as
 * `bittensor-core` computes it. Every ML-DSA and Falcon key of the wallet derives from it.
 *
 * @throws if the mnemonic is not a valid 24-word BIP39 phrase.
 * @example
 * ```ts
 * import { fixedKey, masterFromMnemonic } from '@taocan/bittensor-post-quantum'
 * const key = fixedKey(masterFromMnemonic(mnemonic))
 * ```
 */
export function masterFromMnemonic(mnemonic: string, passphrase = ''): Uint8Array {
  if (mnemonic.trim().split(/\s+/).length !== 24 || !mnemonicValidate(mnemonic))
    throw new Error('post-quantum wallets need a valid 24-word mnemonic')
  return mnemonicToLegacySeed(mnemonic, passphrase, false, 32)
}

/** HKDF-SHA512 32-byte ML-DSA key seed for (profile, role, index). Low-level; most callers want {@link fixedKey}. */
export function deriveKeySeed(master: Uint8Array, profile: number, index: bigint, role = ROLE_TRANSACTION): Uint8Array {
  if (master.length !== 32)
    throw new Error('master seed must be 32 bytes')
  if (role !== ROLE_TRANSACTION)
    throw new Error('unsupported key role')
  const info = concat(new Uint8Array([VERSION, profile, role]), u64le(index))
  return hkdf(sha512, master, DERIVATION_SALT, info, 32)
}

/** SHAKE256 64-byte commitment to an ML-DSA-65 public key. */
export function commitment(publicKey: Uint8Array): Uint8Array {
  return shake256(concat(KEY_DOMAIN, new Uint8Array([VERSION, ROTATING_ALGORITHM]), publicKey), { dkLen: 64 })
}

/** 66-byte account descriptor: `[2, profile] || initialCommitment`. */
export function descriptor(profile: number, initialCommitment: Uint8Array): Uint8Array {
  return concat(new Uint8Array([VERSION, profile]), initialCommitment)
}

/** 32-byte account id (the bytes behind the SS58 address): blake2_256 of the domain and descriptor. */
export function accountId(descriptorBytes: Uint8Array): Uint8Array {
  return blake2b(concat(ACCOUNT_DOMAIN, descriptorBytes), { dkLen: 32 })
}

/**
 * True when the account bytes are neither a decodable Ed25519 point (permissive
 * ZIP-215, like curve25519-dalek) nor a Ristretto point, so no classical key can
 * ever sign for it.
 */
export function rejectsLegacyPublicKeys(account: Uint8Array): boolean {
  const decodes = (f: () => unknown) => {
    try {
      f()
      return true
    }
    catch {
      return false
    }
  }
  return !decodes(() => ed25519.Point.fromBytes(account, true)) && !decodes(() => ristretto255.Point.fromBytes(account))
}

/** An ML-DSA-65 fixed-key (profile 5) wallet key. `secretKey` is secret. */
export interface FixedKey {
  /** Derivation index the key search settled on. */
  index: bigint
  publicKey: Uint8Array
  secretKey: Uint8Array
  commitment: Uint8Array
  account: Uint8Array
}

/**
 * The wallet's fixed (profile 5) ML-DSA-65 transaction key, as the official SDK derives it.
 *
 * @example
 * ```ts
 * import { encodeAddress } from '@polkadot/util-crypto'
 * import { fixedKey, masterFromMnemonic } from '@taocan/bittensor-post-quantum'
 * const key = fixedKey(masterFromMnemonic(mnemonic))
 * const address = encodeAddress(key.account, 42) // same as mldsaAccount(mnemonic).address
 * ```
 */
export function fixedKey(master: Uint8Array): FixedKey {
  for (let i = 0n; i < BigInt(KEY_SEARCH_LIMIT); i++) {
    const seed = deriveKeySeed(master, FIXED_ALGORITHM, i)
    const { publicKey, secretKey } = ml_dsa65.keygen(seed)
    const c = commitment(publicKey)
    const account = accountId(descriptor(FIXED_ALGORITHM, c))
    if (c.some(b => b !== 0) && rejectsLegacyPublicKeys(account))
      return { index: i, publicKey, secretKey, commitment: c, account }
  }
  throw new Error('post-quantum account derivation exhausted its bounded key search')
}

/** The 2058-byte proof header of a key: `account || 2 || 5 || u64le(0) || pk || commitment`. */
export function header(key: FixedKey): Uint8Array {
  return concat(key.account, new Uint8Array([VERSION, FIXED_ALGORITHM]), u64le(0n), key.publicKey, key.commitment)
}

/**
 * Sign an encoded (call, extensions, implicit) payload. Returns the 5367-byte signer
 * address. Signing is hedged with fresh randomness unless `randomness` is given.
 * To sign a whole extrinsic use {@link signExtrinsic} instead.
 *
 * @example
 * ```ts
 * import { fixedKey, masterFromMnemonic, signPayload, verifySignerAddress } from '@taocan/bittensor-post-quantum'
 * const key = fixedKey(masterFromMnemonic(mnemonic))
 * const proof = signPayload(key, payload) // Uint8Array(5367)
 * verifySignerAddress(proof, payload) // true
 * ```
 */
export function signPayload(key: FixedKey, payload: Uint8Array, randomness?: Uint8Array): Uint8Array {
  const h = header(key)
  const signature = ml_dsa65.sign(concat(TRANSACTION_DOMAIN, h, payload), key.secretKey, {
    context: TRANSACTION_CONTEXT,
    ...(randomness ? { extraEntropy: randomness } : {}),
  })
  if (h.length !== HEADER_LEN || signature.length !== SIGNATURE_LEN)
    throw new Error('unexpected ML-DSA encoding length')
  return concat(h, signature)
}

/**
 * Verify an ML-DSA signer address (proof) over a payload, with the same stateless checks
 * the runtime runs. Returns false, never throws, for malformed input.
 *
 * @example
 * ```ts
 * import { verifySignerAddress } from '@taocan/bittensor-post-quantum'
 * if (!verifySignerAddress(proof, payload)) throw new Error('bad signature')
 * ```
 */
export function verifySignerAddress(address: Uint8Array, payload: Uint8Array): boolean {
  if (address.length !== SIGNER_ADDRESS_LEN)
    return false
  const h = address.subarray(0, HEADER_LEN)
  const account = h.subarray(0, 32)
  const pk = h.subarray(42, 42 + PUBLIC_KEY_LEN)
  const next = h.subarray(42 + PUBLIC_KEY_LEN)
  const generation = new DataView(h.buffer, h.byteOffset + 34, 8).getBigUint64(0, true)
  const c = commitment(pk)
  const stateless = h[32] === VERSION && h[33] === FIXED_ALGORITHM && generation === 0n
    && next.every((b, i) => b === c[i])
    && accountId(descriptor(FIXED_ALGORITHM, c)).every((b, i) => b === account[i])
    && rejectsLegacyPublicKeys(account)
  if (!stateless)
    return false
  return ml_dsa65.verify(address.subarray(HEADER_LEN), concat(TRANSACTION_DOMAIN, h, payload), pk, { context: TRANSACTION_CONTEXT })
}

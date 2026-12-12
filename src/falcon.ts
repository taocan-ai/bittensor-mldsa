/**
 * Bittensor Falcon-512 and Falcon-1024 accounts (profiles 6 to 9), byte-compatible with:
 *   - runtime verification: RaoFoundation/subtensor primitives/hashed/src/falcon.rs
 *   - wallet derivation:    RaoFoundation/subtensor sdk/bittensor-core/src/keys/{mldsa,falcon}.rs
 * (main @ 91ecc5cc1ee943ff2c783c0cca64ef49795f0ad8, runtime spec 502).
 *
 * This is the original Falcon padded signature format, not final FN-DSA. Key
 * generation and signing run in fn-dsa 0.3.0 (the backend the chain pins) compiled to
 * WASM, because the seed-to-key mapping is a wallet recovery contract that another
 * Falcon implementation does not reproduce. Everything else here is hashing.
 *
 * Profiles: 6 Falcon-512 rotating, 7 Falcon-512 fixed, 8 Falcon-1024 rotating,
 *           9 Falcon-1024 fixed. Fixed accounts need no registration. Rotating accounts
 *           must be registered on chain (with a reserve) before they can sign.
 * Wallet:  24-word BIP39 mnemonic -> master = BIP39 seed[0..32]
 *          key seed(index) = HKDF-SHA512(salt "bittensor/falcon/v1/derive", ikm master,
 *                                        info SCALE(u8 2, u8 profile, u8 role 0, u64 index), 32 bytes)
 *          key pair = fn-dsa keygen fed by SHAKE256("bittensor/falcon/v1/keygen" || [2, profile] || key seed)
 *          fixed:    the first index in 0..256 whose account can't be read as an Ed25519
 *                    or Ristretto public key is the wallet's only key.
 *          rotating: index 0 fixes the account; the key for generation g is index g.
 * Account: commitment = SHAKE256("bittensor/falcon/v1/key" || [2, profile] || pk, 64)
 *          descriptor = [2, profile] || initial commitment (66 bytes)
 *          account    = blake2_256("bittensor/falcon/v1/account" || descriptor)
 * Signing: header = account || 2 || profile || u64le(generation) || pk || next commitment
 *          digest = SHAKE256("bittensor/falcon/v1/message" || [2, profile]
 *                            || SCALE bytes("bittensor/falcon/v1/tx") || pk
 *                            || "bittensor/falcon/v1/transaction" || header || payload, 64)
 *          signature = Falcon padded signature of digest (nonce || digest hashed to a point)
 *          proof = header || signature (1669 or 3179 bytes), sent as MultiAddress::Raw
 *          with the fixed 64-byte carrier 0x4d.. in the Ed25519 signature slot.
 *
 * Falcon accounts sign transactions only. The chain has no arbitrary-message or HTTP
 * authentication signatures for them.
 *
 * Changing anything here changes users' addresses or breaks their signatures.
 */
import { blake2b } from '@noble/hashes/blake2.js'
import { hkdf } from '@noble/hashes/hkdf.js'
import { sha512 } from '@noble/hashes/sha2.js'
import { shake256 } from '@noble/hashes/sha3.js'
import { falconWasm } from './falcon-wasm.js'
import { descriptor, rejectsLegacyPublicKeys, ROLE_TRANSACTION, VERSION } from './mldsa.js'

/** Profile 6: Falcon-512 with a rotating key. Needs on-chain registration (with a reserve). */
export const FALCON512_ROTATING = 6
/** Profile 7: Falcon-512 with a fixed key. The default of {@link falconAccount}; no registration. */
export const FALCON512_FIXED = 7
/** Profile 8: Falcon-1024 with a rotating key. Needs on-chain registration (with a reserve). */
export const FALCON1024_ROTATING = 8
/** Profile 9: Falcon-1024 with a fixed key. No registration. */
export const FALCON1024_FIXED = 9
/** A Falcon wire profile (subtensor "crypto type"): 6, 7, 8 or 9. */
export type FalconProfile = 6 | 7 | 8 | 9
/** Fixed-key Falcon profiles: 7 (Falcon-512) and 9 (Falcon-1024). */
export type FalconFixedProfile = 7 | 9
/** Rotating-key Falcon profiles: 6 (Falcon-512) and 8 (Falcon-1024). */
export type FalconRotatingProfile = 6 | 8

/** Upper bound of the fixed-key derivation index search (256). */
export const FALCON_KEY_SEARCH_LIMIT = 256
/** Largest payload the runtime hashes (16 MiB). */
export const FALCON_MAX_PAYLOAD_LEN = 16 * 1024 * 1024

const ascii = (s: string) => new TextEncoder().encode(s)
/** Domain-separation strings of the Falcon scheme (`bittensor/falcon/v1/...`). */
export const FALCON_DERIVATION_SALT = ascii('bittensor/falcon/v1/derive')
export const FALCON_KEY_DOMAIN = ascii('bittensor/falcon/v1/key')
export const FALCON_ACCOUNT_DOMAIN = ascii('bittensor/falcon/v1/account')
export const FALCON_MESSAGE_DOMAIN = ascii('bittensor/falcon/v1/message')
export const FALCON_TRANSACTION_DOMAIN = ascii('bittensor/falcon/v1/transaction')
export const FALCON_TRANSACTION_CONTEXT = ascii('bittensor/falcon/v1/tx')

/** Sizes of a Falcon profile. */
export interface FalconParams {
  /** Falcon degree: 512 or 1024. */
  degree: 512 | 1024
  fixed: boolean
  publicKeyLen: number
  secretKeyLen: number
  signatureLen: number
  headerLen: number
  /** Length of the whole proof, the bytes that go in MultiAddress::Raw. */
  proofLen: number
}

const PARAMS_512 = { degree: 512, publicKeyLen: 897, secretKeyLen: 1281, signatureLen: 666, headerLen: 1003, proofLen: 1669 } as const
const PARAMS_1024 = { degree: 1024, publicKeyLen: 1793, secretKeyLen: 2305, signatureLen: 1280, headerLen: 1899, proofLen: 3179 } as const

/** True for 6, 7, 8 and 9. */
export function isFalconProfile(profile: number): profile is FalconProfile {
  return profile === 6 || profile === 7 || profile === 8 || profile === 9
}

/**
 * Sizes of a Falcon profile.
 *
 * @example
 * ```ts
 * falconParams(7).proofLen // 1669
 * falconParams(9).proofLen // 3179
 * ```
 */
export function falconParams(profile: number): FalconParams {
  if (!isFalconProfile(profile))
    throw new Error(`unsupported Falcon profile ${profile}`)
  return { ...(profile <= 7 ? PARAMS_512 : PARAMS_1024), fixed: profile === 7 || profile === 9 }
}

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

function equal(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((v, i) => v === b[i])
}

/** HKDF-SHA512 key seed for (profile, role, index), under the Falcon derivation salt. */
export function deriveFalconKeySeed(master: Uint8Array, profile: FalconProfile, index: bigint, role = ROLE_TRANSACTION): Uint8Array {
  falconParams(profile)
  if (master.length !== 32)
    throw new Error('master seed must be 32 bytes')
  if (role !== ROLE_TRANSACTION)
    throw new Error('unsupported key role')
  const info = concat(new Uint8Array([VERSION, profile, role]), u64le(index))
  return hkdf(sha512, master, FALCON_DERIVATION_SALT, info, 32)
}

/** Commitment to a public key. It binds the exact profile as well as the key. */
export function falconCommitment(profile: FalconProfile, publicKey: Uint8Array): Uint8Array {
  if (publicKey.length !== falconParams(profile).publicKeyLen)
    throw new Error('invalid Falcon public key length for this profile')
  return shake256(concat(FALCON_KEY_DOMAIN, new Uint8Array([VERSION, profile]), publicKey), { dkLen: 64 })
}

/** Account id of a 66-byte Falcon descriptor ([2, profile] || initial commitment). */
export function falconAccountId(descriptorBytes: Uint8Array): Uint8Array {
  if (descriptorBytes.length !== 66 || descriptorBytes[0] !== VERSION || !isFalconProfile(descriptorBytes[1]!))
    throw new Error('not a Falcon account descriptor')
  return blake2b(concat(FALCON_ACCOUNT_DOMAIN, descriptorBytes), { dkLen: 32 })
}

/** A raw Falcon key pair. */
export interface FalconKeypair {
  publicKey: Uint8Array
  /** Falcon signing key in the standard encoding (f, g, F). */
  secretKey: Uint8Array
}

/** The key pair the chain's backend derives from a 32-byte key seed. */
export async function falconKeypair(profile: FalconProfile, seed: Uint8Array): Promise<FalconKeypair> {
  const { publicKeyLen, secretKeyLen } = falconParams(profile)
  if (seed.length !== 32)
    throw new Error('Falcon key seed must be 32 bytes')
  const wasm = await falconWasm()
  const io = () => new Uint8Array(wasm.memory.buffer, wasm.falcon_io(), wasm.falcon_io_len())
  try {
    io().set(seed, 0)
    if (wasm.falcon_keygen(profile) !== publicKeyLen)
      throw new Error('Falcon key generation failed')
    const out = io()
    return { publicKey: out.slice(0, publicKeyLen), secretKey: out.slice(publicKeyLen, publicKeyLen + secretKeyLen) }
  }
  finally {
    wasm.falcon_wipe()
  }
}

/** A Falcon wallet key with everything needed to sign. `seed` and `secretKey` are secret. */
export interface FalconKey {
  profile: FalconProfile
  /** Derivation index of this key's seed. */
  index: bigint
  /** 0 for fixed accounts. For rotating accounts, the authority generation this key signs for. */
  generation: bigint
  seed: Uint8Array
  publicKey: Uint8Array
  secretKey: Uint8Array
  /** Commitment to this key's public key. */
  commitment: Uint8Array
  /** Commitment that fixes the account: the descriptor is [2, profile] || initialCommitment. */
  initialCommitment: Uint8Array
  /** Commitment the proof names as the next authority. Equal to `commitment` for fixed accounts. */
  nextCommitment: Uint8Array
  /** 32-byte account id, the bytes behind the SS58 address. */
  account: Uint8Array
}

async function keyAt(master: Uint8Array, profile: FalconProfile, index: bigint) {
  const seed = deriveFalconKeySeed(master, profile, index)
  const pair = await falconKeypair(profile, seed)
  return { seed, ...pair, commitment: falconCommitment(profile, pair.publicKey) }
}

/**
 * The wallet's fixed (profile 7 or 9) transaction key, as the official SDK derives it.
 *
 * @example
 * ```ts
 * import { falconFixedKey, FALCON1024_FIXED, masterFromMnemonic } from '@taocan/bittensor-post-quantum'
 * const key512 = await falconFixedKey(masterFromMnemonic(mnemonic))
 * const key1024 = await falconFixedKey(masterFromMnemonic(mnemonic), FALCON1024_FIXED)
 * ```
 */
export async function falconFixedKey(master: Uint8Array, profile: FalconFixedProfile = FALCON512_FIXED): Promise<FalconKey> {
  if (!falconParams(profile).fixed)
    throw new Error('not a fixed Falcon profile')
  for (let index = 0n; index < BigInt(FALCON_KEY_SEARCH_LIMIT); index++) {
    const key = await keyAt(master, profile, index)
    const account = falconAccountId(descriptor(profile, key.commitment))
    if (key.commitment.some(b => b !== 0) && rejectsLegacyPublicKeys(account))
      return { profile, index, generation: 0n, ...key, initialCommitment: key.commitment, nextCommitment: key.commitment, account }
  }
  throw new Error('post-quantum account derivation exhausted its bounded key search')
}

/**
 * A rotating (profile 6 or 8) wallet's key for an authority generation. The account
 * never changes; `generation` must be the value the chain currently holds for it.
 * The account has to be registered on chain before the runtime accepts its proofs.
 */
export async function falconRotatingKey(master: Uint8Array, profile: FalconRotatingProfile, generation = 0n): Promise<FalconKey> {
  if (falconParams(profile).fixed)
    throw new Error('not a rotating Falcon profile')
  if (generation < 0n || generation >= 0xFFFF_FFFF_FFFF_FFFFn)
    throw new Error('invalid generation')
  const initial = await keyAt(master, profile, 0n)
  const current = generation === 0n ? initial : await keyAt(master, profile, generation)
  const next = await keyAt(master, profile, generation + 1n)
  return {
    profile,
    index: generation,
    generation,
    ...current,
    initialCommitment: initial.commitment,
    nextCommitment: next.commitment,
    account: falconAccountId(descriptor(profile, initial.commitment)),
  }
}

/** The 66-byte account descriptor of a key. */
export function falconDescriptor(key: Pick<FalconKey, 'profile' | 'initialCommitment'>): Uint8Array {
  return descriptor(key.profile, key.initialCommitment)
}

export function falconHeader(key: Pick<FalconKey, 'account' | 'profile' | 'generation' | 'publicKey' | 'nextCommitment'>): Uint8Array {
  const h = concat(key.account, new Uint8Array([VERSION, key.profile]), u64le(key.generation), key.publicKey, key.nextCommitment)
  if (h.length !== falconParams(key.profile).headerLen)
    throw new Error('unexpected Falcon header length')
  return h
}

/**
 * The 64-byte digest Falcon signs: a domain-separated SHAKE256 transcript binding the
 * profile, the purpose, the public key, the whole header and the whole payload.
 */
export function falconTransactionDigest(header: Uint8Array, payload: Uint8Array): Uint8Array {
  const profile = header[33]!
  const { headerLen, publicKeyLen } = falconParams(profile)
  if (header.length !== headerLen || header[32] !== VERSION)
    throw new Error('invalid Falcon header')
  if (payload.length > FALCON_MAX_PAYLOAD_LEN)
    throw new Error('Falcon payload exceeds protocol limit')
  const hash = shake256.create({ dkLen: 64 })
  hash.update(FALCON_MESSAGE_DOMAIN)
  hash.update(new Uint8Array([VERSION, profile]))
  // SCALE bytes: compact length (22 << 2) then the context.
  hash.update(new Uint8Array([FALCON_TRANSACTION_CONTEXT.length << 2]))
  hash.update(FALCON_TRANSACTION_CONTEXT)
  hash.update(header.subarray(42, 42 + publicKeyLen))
  hash.update(FALCON_TRANSACTION_DOMAIN)
  hash.update(header)
  hash.update(payload)
  return hash.digest()
}

function freshRandomness(): Uint8Array {
  const random = new Uint8Array(32)
  // Fail closed: no fallback when the platform has no CSPRNG.
  globalThis.crypto.getRandomValues(random)
  return random
}

/**
 * Sign an encoded (call, extensions, implicit) payload. Returns the whole proof
 * (1669 bytes for Falcon-512, 3179 for Falcon-1024). Signing uses 32 bytes of fresh
 * randomness unless `randomness` is given; the backend also mixes in the key seed and
 * the digest, and verifies the signature before returning it.
 *
 * @example
 * ```ts
 * import { falconFixedKey, masterFromMnemonic, signFalconPayload, verifyFalconProof } from '@taocan/bittensor-post-quantum'
 * const key = await falconFixedKey(masterFromMnemonic(mnemonic))
 * const proof = await signFalconPayload(key, payload) // Uint8Array(1669)
 * await verifyFalconProof(proof, payload) // true
 * ```
 */
export async function signFalconPayload(key: FalconKey, payload: Uint8Array, randomness?: Uint8Array): Promise<Uint8Array> {
  const { secretKeyLen, signatureLen, proofLen, fixed } = falconParams(key.profile)
  if (key.seed.length !== 32 || key.secretKey.length !== secretKeyLen)
    throw new Error('invalid Falcon key')
  if (randomness && randomness.length !== 32)
    throw new Error('randomness must be 32 bytes')
  if (fixed && !(key.generation === 0n && equal(key.nextCommitment, key.commitment) && equal(key.initialCommitment, key.commitment)))
    throw new Error('invalid fixed Falcon key')
  if (!equal(falconCommitment(key.profile, key.publicKey), key.commitment)
    || !equal(falconAccountId(falconDescriptor(key)), key.account))
    throw new Error('Falcon key does not match its account')
  const header = falconHeader(key)
  const digest = falconTransactionDigest(header, payload)
  const wasm = await falconWasm()
  const io = () => new Uint8Array(wasm.memory.buffer, wasm.falcon_io(), wasm.falcon_io_len())
  let signature: Uint8Array
  try {
    const input = io()
    input.set(key.seed, 0)
    input.set(digest, 32)
    input.set(randomness ?? freshRandomness(), 96)
    input.set(key.secretKey, 128)
    if (wasm.falcon_sign(key.profile) !== signatureLen)
      throw new Error('Falcon signing failed')
    signature = io().slice(0, signatureLen)
  }
  finally {
    wasm.falcon_wipe()
  }
  const proof = concat(header, signature)
  // The signing key must be the one the header names.
  if (proof.length !== proofLen || !await verifyDigest(key.profile, key.publicKey, digest, signature))
    throw new Error('Falcon signing key does not match public key')
  return proof
}

async function verifyDigest(profile: FalconProfile, publicKey: Uint8Array, digest: Uint8Array, signature: Uint8Array): Promise<boolean> {
  return digest.length === 64 && verifyFalconSignature(profile, publicKey, digest, signature)
}

/**
 * Verify a bare Falcon padded signature over a message with the runtime's verifier
 * (fn-dsa-vrfy, original Falcon hash id, no domain context). On chain the message is
 * always the 64-byte transaction digest; any length up to 4 KiB is accepted here so
 * known-answer vectors can be checked.
 */
export async function verifyFalconSignature(profile: FalconProfile, publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): Promise<boolean> {
  if (!isFalconProfile(profile))
    return false
  const { publicKeyLen, signatureLen } = falconParams(profile)
  if (publicKey.length !== publicKeyLen || signature.length !== signatureLen || message.length > 4096)
    return false
  const wasm = await falconWasm()
  const io = new Uint8Array(wasm.memory.buffer, wasm.falcon_io(), wasm.falcon_io_len())
  io.set(publicKey, 0)
  io.set(signature, publicKeyLen)
  io.set(message, publicKeyLen + signatureLen)
  return wasm.falcon_verify(profile, message.length) === 1
}

/** Fields of a decoded Falcon proof. */
export interface FalconProof {
  account: Uint8Array
  profile: FalconProfile
  generation: bigint
  publicKey: Uint8Array
  nextCommitment: Uint8Array
  signature: Uint8Array
  header: Uint8Array
}

/** Split a proof into its fields. Returns undefined unless the length and version are exact. */
export function decodeFalconProof(proof: Uint8Array): FalconProof | undefined {
  const profile = proof[33]
  if (profile === undefined || !isFalconProfile(profile) || proof[32] !== VERSION)
    return undefined
  const { publicKeyLen, headerLen, proofLen } = falconParams(profile)
  if (proof.length !== proofLen)
    return undefined
  return {
    account: proof.subarray(0, 32),
    profile,
    generation: new DataView(proof.buffer, proof.byteOffset + 34, 8).getBigUint64(0, true),
    publicKey: proof.subarray(42, 42 + publicKeyLen),
    nextCommitment: proof.subarray(42 + publicKeyLen, headerLen),
    signature: proof.subarray(headerLen),
    header: proof.subarray(0, headerLen),
  }
}

/** Authority the chain holds for a rotating account, resolved independently of the proof. */
export interface FalconAuthority {
  /** The account's 66-byte descriptor. */
  descriptor: Uint8Array
  generation: bigint
  /** Commitment to the currently authorized key. */
  commitment: Uint8Array
}

/**
 * Verify a proof over a payload.
 *
 * Fixed profiles are self-authenticating, so this runs exactly the runtime's stateless
 * checks. A rotating proof only says which key signed; whether that key is authorized
 * is chain state, so rotating proofs need `authority` and are rejected without it.
 * Returns false, never throws, for malformed input.
 *
 * @example
 * ```ts
 * if (!(await verifyFalconProof(proof, payload))) throw new Error('bad signature')
 * ```
 */
export async function verifyFalconProof(proof: Uint8Array, payload: Uint8Array, authority?: FalconAuthority): Promise<boolean> {
  const p = decodeFalconProof(proof)
  if (!p || payload.length > FALCON_MAX_PAYLOAD_LEN)
    return false
  const current = falconCommitment(p.profile, p.publicKey)
  if (current.every(b => b === 0) || p.nextCommitment.every(b => b === 0))
    return false
  if (falconParams(p.profile).fixed) {
    const stateless = p.generation === 0n
      && equal(p.nextCommitment, current)
      && equal(falconAccountId(descriptor(p.profile, current)), p.account)
      && rejectsLegacyPublicKeys(p.account)
    if (!stateless)
      return false
    if (authority && !(authority.generation === 0n && equal(authority.commitment, current) && equal(authority.descriptor, descriptor(p.profile, current))))
      return false
  }
  else {
    if (!authority || authority.descriptor.length !== 66 || authority.descriptor[0] !== VERSION || authority.descriptor[1] !== p.profile)
      return false
    const authorized = authority.generation !== 0xFFFF_FFFF_FFFF_FFFFn
      && authority.generation === p.generation
      && equal(falconAccountId(authority.descriptor), p.account)
      && equal(authority.commitment, current)
      && !equal(p.nextCommitment, current)
    if (!authorized)
      return false
  }
  return verifyDigest(p.profile, p.publicKey, falconTransactionDigest(p.header, payload), p.signature)
}

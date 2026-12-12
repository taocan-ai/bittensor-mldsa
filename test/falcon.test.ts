import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import { falcon1024padded, falcon512padded } from '@noble/post-quantum/falcon.js'
import { hexToU8a, u8aToHex } from '@polkadot/util'
import { encodeAddress } from '@polkadot/util-crypto'
import {
  decodeFalconProof,
  deriveFalconKeySeed,
  FALCON1024_FIXED,
  FALCON1024_ROTATING,
  FALCON512_FIXED,
  FALCON512_ROTATING,
  falconAccountId,
  falconCommitment,
  falconDescriptor,
  falconFixedKey,
  falconHeader,
  falconKeypair,
  falconParams,
  falconRotatingKey,
  falconTransactionDigest,
  signFalconPayload,
  verifyFalconSignature,
  verifyFalconProof,
} from '../src/falcon.js'
import type { FalconKey, FalconProfile } from '../src/falcon.js'
import { FALCON_WASM_LENGTH, FALCON_WASM_SHA256, falconWasmBytes } from '../src/falcon-wasm-bytes.js'
import { setFalconWasm } from '../src/falcon-wasm.js'
import { masterFromMnemonic, rejectsLegacyPublicKeys } from '../src/mldsa.js'
import { falconAccount } from '../src/polkadot.js'

const hex = (s: string) => hexToU8a(`0x${s}`)
const h = (b: Uint8Array) => u8aToHex(b, -1, false)
const json = (name: string) => JSON.parse(readFileSync(new URL(name, import.meta.url), 'utf8'))
const sdk = json('./falcon-sdk-vectors.json')
const kat = json('./falcon-kat.json')
const noble = (profile: number) => (profile <= 7 ? falcon512padded : falcon1024padded)
const PROFILES: FalconProfile[] = [FALCON512_ROTATING, FALCON512_FIXED, FALCON1024_ROTATING, FALCON1024_FIXED]
const payload = new TextEncoder().encode('chain/call/nonce/era/metadata')
const master = masterFromMnemonic(sdk.mnemonic)

const keys = new Map<number, Promise<FalconKey>>()
function keyFor(profile: FalconProfile, generation = 0n): Promise<FalconKey> {
  const id = profile * 1000 + Number(generation)
  if (!keys.has(id))
    keys.set(id, profile === 7 || profile === 9 ? falconFixedKey(master, profile) : falconRotatingKey(master, profile as 6 | 8, generation))
  return keys.get(id)!
}
const authority = (key: FalconKey) => ({ descriptor: falconDescriptor(key), generation: key.generation, commitment: key.commitment })

describe('Falcon WASM module', () => {
  it('the embedded copy is byte-identical to wasm/falcon.wasm', () => {
    const file = readFileSync(new URL('../wasm/falcon.wasm', import.meta.url))
    const sha = (b: Uint8Array) => createHash('sha256').update(b).digest('hex')
    assert.equal(FALCON_WASM_LENGTH, file.length)
    assert.equal(FALCON_WASM_SHA256, sha(file))
    assert.equal(sha(falconWasmBytes()), sha(file))
  })

  it('needs no imports, so it runs anywhere WebAssembly does', () => {
    const module = new WebAssembly.Module(falconWasmBytes() as BufferSource)
    assert.deepEqual(WebAssembly.Module.imports(module), [])
  })
})

describe('Falcon accounts: subtensor SDK recovery vectors (falcon_recovery_vectors)', () => {
  for (const w of sdk.wallets) {
    it(`crypto type ${w.cryptoType} (profile ${w.profile}) restores ${w.ss58}`, async () => {
      const key = await keyFor(w.profile, BigInt(w.generation))
      assert.equal(h(falconDescriptor(key)), w.descriptor)
      assert.equal(encodeAddress(key.account, 42), w.ss58)
      assert.equal(h(key.commitment), w.currentCommitment)
      assert.equal(h(key.nextCommitment), w.nextCommitment)
      assert.equal(h(falconAccountId(hex(w.descriptor))), h(key.account))
      assert.equal(key.generation, BigInt(w.generation))
      const account = await falconAccount(sdk.mnemonic, { profile: w.profile, generation: BigInt(w.generation) })
      assert.equal(account.address, w.ss58)
    })
  }

  it('fixed accounts can never be read as an Ed25519 or Sr25519 key; rotating accounts keep one address', async () => {
    for (const profile of [FALCON512_FIXED, FALCON1024_FIXED] as const) {
      const key = await keyFor(profile)
      assert.equal(rejectsLegacyPublicKeys(key.account), true)
      assert.deepEqual(key.nextCommitment, key.commitment)
      assert.deepEqual(key.initialCommitment, key.commitment)
    }
    for (const profile of [FALCON512_ROTATING, FALCON1024_ROTATING] as const) {
      const [g0, g7] = [await keyFor(profile, 0n), await keyFor(profile, 7n)]
      assert.deepEqual(g0.account, g7.account)
      assert.deepEqual(g0.initialCommitment, g7.initialCommitment)
      assert.deepEqual(g0.commitment, g0.initialCommitment)
      assert.notDeepEqual(g7.commitment, g7.nextCommitment)
      assert.notDeepEqual(g0.publicKey, g7.publicKey)
    }
  })

  it('every profile and every scheme gives a different account for one mnemonic', async () => {
    const accounts = await Promise.all(PROFILES.map(async p => h((await keyFor(p)).account)))
    assert.equal(new Set(accounts).size, 4)
  })

  it('uses the Falcon derivation salt, and rejects bad input', () => {
    const seed = deriveFalconKeySeed(master, FALCON512_FIXED, 0n)
    assert.equal(seed.length, 32)
    assert.notDeepEqual(seed, deriveFalconKeySeed(master, FALCON1024_FIXED, 0n))
    assert.notDeepEqual(seed, deriveFalconKeySeed(master, FALCON512_FIXED, 1n))
    assert.throws(() => deriveFalconKeySeed(master, 5 as never, 0n))
    assert.throws(() => deriveFalconKeySeed(master, FALCON512_FIXED, 0n, 1))
    assert.throws(() => deriveFalconKeySeed(master.subarray(1), FALCON512_FIXED, 0n))
    assert.throws(() => falconCommitment(FALCON512_FIXED, new Uint8Array(1793)))
    assert.throws(() => falconParams(4))
    assert.throws(() => masterFromMnemonic(sdk.mnemonic.split(' ').slice(0, 11).concat('about').join(' ')))
  })
})

describe('Falcon signing', () => {
  for (const profile of PROFILES) {
    const generation = profile === 6 || profile === 8 ? 7n : 0n
    it(`profile ${profile}: signs, has the wire lengths, and every field is authenticated`, async () => {
      const key = await keyFor(profile, generation)
      const p = falconParams(profile)
      const proof = await signFalconPayload(key, payload)
      assert.equal(proof.length, p.proofLen)
      assert.equal(falconHeader(key).length, p.headerLen)
      assert.equal(key.publicKey.length, p.publicKeyLen)
      assert.equal(key.secretKey.length, p.secretKeyLen)
      assert.equal(key.publicKey[0], p.degree === 512 ? 9 : 10)
      const auth = authority(key)
      assert.equal(await verifyFalconProof(proof, payload, auth), true)
      assert.equal(await verifyFalconProof(proof, new TextEncoder().encode('different call'), auth), false)
      assert.equal(await verifyFalconProof(proof, payload, { ...auth, generation: generation + 1n }), false)
      // Fixed accounts authenticate themselves; rotating ones never do.
      assert.equal(await verifyFalconProof(proof, payload), p.fixed)

      const decoded = decodeFalconProof(proof)!
      assert.equal(decoded.generation, generation)
      assert.deepEqual(decoded.publicKey, key.publicKey)
      assert.equal(decodeFalconProof(proof.subarray(0, proof.length - 1)), undefined)
      assert.equal(decodeFalconProof(new Uint8Array([...proof, 0])), undefined)
      for (const size of [0, 33, 42])
        assert.equal(await verifyFalconProof(proof.subarray(0, size), payload, auth), false)

      // account, version, profile, generation, public key, next commitment, signature, padding
      for (const offset of [0, 32, 33, 34, 42 + 42, p.headerLen - 64, p.headerLen + 50, proof.length - 1]) {
        const bad = proof.slice()
        bad[offset]! ^= 1
        assert.equal(await verifyFalconProof(bad, payload, auth), false, `offset ${offset}`)
      }
    })
  }

  it('is deterministic for fixed randomness and hedged otherwise', async () => {
    const key = await keyFor(FALCON512_FIXED)
    const zero = new Uint8Array(32)
    const [a, b, c, d] = await Promise.all([
      signFalconPayload(key, payload, zero),
      signFalconPayload(key, payload, zero),
      signFalconPayload(key, payload, new Uint8Array(32).fill(1)),
      signFalconPayload(key, payload),
    ])
    assert.deepEqual(a, b)
    assert.notDeepEqual(a, c)
    assert.notDeepEqual(a, d)
    assert.equal(await verifyFalconProof(c, payload), true)
    assert.equal(await verifyFalconProof(d, payload), true)
    await assert.rejects(signFalconPayload(key, payload, new Uint8Array(31)))
  })

  it('refuses a key that does not match its account or its public key', async () => {
    const key = await keyFor(FALCON512_FIXED)
    const other = await falconKeypair(FALCON512_FIXED, new Uint8Array(32).fill(3))
    await assert.rejects(signFalconPayload({ ...key, secretKey: other.secretKey }, payload), /does not match|failed/)
    await assert.rejects(signFalconPayload({ ...key, publicKey: other.publicKey }, payload), /does not match/)
    await assert.rejects(signFalconPayload({ ...key, generation: 1n }, payload), /invalid fixed/)
    const account = key.account.slice()
    account[0]! ^= 1
    await assert.rejects(signFalconPayload({ ...key, account }, payload), /does not match/)
  })

  it('a fixed proof for an account a classical key could also claim is rejected', async () => {
    // Find a fixed-profile key whose account decodes as a curve point, as the upstream
    // tests do, and check the stateless rule rejects its otherwise valid proof.
    for (let i = 0; i < 64; i++) {
      const seed = new Uint8Array(32).fill(i)
      const pair = await falconKeypair(FALCON512_FIXED, seed)
      const commitment = falconCommitment(FALCON512_FIXED, pair.publicKey)
      const account = falconAccountId(new Uint8Array([2, FALCON512_FIXED, ...commitment]))
      if (rejectsLegacyPublicKeys(account))
        continue
      const key: FalconKey = { profile: FALCON512_FIXED, index: 0n, generation: 0n, seed, ...pair, commitment, initialCommitment: commitment, nextCommitment: commitment, account }
      const proof = await signFalconPayload(key, payload)
      assert.equal(await verifyFalconProof(proof, payload), false)
      return
    }
    assert.fail('no on-curve account found in 64 tries')
  })

  it('accepts a precompiled module, as Cloudflare Workers require', async () => {
    const key = await keyFor(FALCON1024_FIXED)
    setFalconWasm(new WebAssembly.Module(falconWasmBytes() as BufferSource))
    const proof = await signFalconPayload(key, payload)
    assert.equal(await verifyFalconProof(proof, payload), true)
    setFalconWasm(new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0]))
    await assert.rejects(signFalconPayload(key, payload))
    setFalconWasm(falconWasmBytes())
    assert.equal(await verifyFalconProof(proof, payload), true)
  })
})

describe('independent verifier: @noble/post-quantum Falcon', () => {
  for (const profile of PROFILES) {
    it(`profile ${profile}: noble verifies our signature, and we verify noble's`, async () => {
      const key = await keyFor(profile)
      const proof = await signFalconPayload(key, payload)
      const { signature, header, publicKey } = decodeFalconProof(proof)!
      const digest = falconTransactionDigest(header, payload)
      const other = falconTransactionDigest(header, new Uint8Array([1]))
      // Our signature, checked by an implementation that shares no code with fn-dsa.
      assert.equal(noble(profile).verify(signature, digest, publicKey), true)
      assert.equal(noble(profile).verify(signature, other, publicKey), false)
      // Both implementations agree on the public key of our signing key.
      assert.deepEqual(noble(profile).getPublicKey(key.secretKey), key.publicKey)
      // noble signs with our key; the chain's verifier (fn-dsa-vrfy in WASM) accepts it.
      const theirs = noble(profile).sign(digest, key.secretKey)
      assert.equal(theirs.length, falconParams(profile).signatureLen)
      assert.equal(await verifyFalconSignature(profile, publicKey, digest, theirs), true)
      assert.equal(await verifyFalconSignature(profile, publicKey, other, theirs), false)
    })
  }
})

describe('original Falcon known-answer vectors (fn-dsa-vrfy 0.3.0, via subtensor falcon_tests.rs)', () => {
  for (const v of kat.vectors) {
    it(`Falcon-${v.degree}: the chain's verifier and noble both accept it, and reject a flipped bit`, async () => {
      const profile = v.degree === 512 ? FALCON512_FIXED : FALCON1024_FIXED
      const [publicKey, message, signature] = [hex(v.publicKey), hex(v.message), hex(v.signature)]
      assert.equal(await verifyFalconSignature(profile, publicKey, message, signature), true)
      assert.equal(noble(profile).verify(signature, message, publicKey), true)
      const bad = signature.slice()
      bad[50]! ^= 1
      assert.equal(await verifyFalconSignature(profile, publicKey, message, bad), false)
      assert.equal(noble(profile).verify(bad, message, publicKey), false)
      // Non-canonical padding and the wrong degree fail closed.
      const padded = signature.slice()
      padded[padded.length - 1] = 0xFF
      assert.equal(await verifyFalconSignature(profile, publicKey, message, padded), false)
      assert.equal(await verifyFalconSignature(profile === FALCON512_FIXED ? FALCON1024_FIXED : FALCON512_FIXED, publicKey, message, signature), false)
    })
  }
})

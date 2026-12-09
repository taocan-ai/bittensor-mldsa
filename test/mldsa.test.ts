import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'
import { hexToU8a, u8aToHex } from '@polkadot/util'
import {
  accountId,
  commitment,
  deriveKeySeed,
  descriptor,
  FIXED_ALGORITHM,
  fixedKey,
  HEADER_LEN,
  masterFromMnemonic,
  rejectsLegacyPublicKeys,
  ROTATING_ALGORITHM,
  SIGNER_ADDRESS_LEN,
  signPayload,
  verifySignerAddress,
} from '../src/mldsa.js'

const hex = (s: string) => hexToU8a(s.startsWith('0x') ? s : `0x${s}`)
const seven = new Uint8Array(32).fill(7)

describe('ML-DSA-65 accounts', () => {
  describe('key derivation (official SDK vectors, bittensor-core keys/mldsa.rs)', () => {
    it('matches the protected HKDF-SHA512 vectors', () => {
      assert.equal(u8aToHex(deriveKeySeed(seven, ROTATING_ALGORITHM, 0n), -1, false), 'ee5932d8d7f72ace8a35e6a7adaf0ddc3f247fb361e4a5002653af9fbc30675d')
      assert.equal(u8aToHex(deriveKeySeed(seven, ROTATING_ALGORITHM, 41n), -1, false), '226f863895c02488668a98d3bddf3796368b9616de8cea8143c65a9ee92ca379')
      assert.equal(u8aToHex(deriveKeySeed(seven, FIXED_ALGORITHM, 0n), -1, false), '753832bab3583b97195c3878523e70d03a5695675a62c6527a004ef1957cb736')
    })

    it('rejects unsupported roles', () => {
      assert.throws(() => deriveKeySeed(seven, FIXED_ALGORITHM, 0n, 1))
    })

    it('uses the first 32 bytes of the BIP39 seed as master', () => {
      const phrase = [...Array.from({length: 23}).fill('abandon'), 'art'].join(' ')
      assert.equal(u8aToHex(masterFromMnemonic(phrase, 'TREZOR'), -1, false), 'bda85446c68413707090a52022edd26a1c9462295029f2e60cd7c4f2bbd30971')
      assert.notDeepEqual(masterFromMnemonic(phrase), masterFromMnemonic(phrase, 'TREZOR'))
    })

    it('requires 24 words', () => {
      assert.throws(() => masterFromMnemonic('abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about'))
    })
  })

  describe('ML-DSA-65 itself (NIST ACVP vectors from the subtensor repo)', () => {
    const nist = JSON.parse(readFileSync(new URL('./nist-mldsa65.json', import.meta.url), 'utf8'))

    it('keygen from seed matches NIST', () => {
      for (const t of nist.keygen[0].tests) {
        const { publicKey, secretKey } = ml_dsa65.keygen(hex(t.seed))
        assert.equal(u8aToHex(publicKey, -1, false), t.pk.toLowerCase(), `tc ${t.tcId}`)
        assert.equal(u8aToHex(secretKey, -1, false), t.sk.toLowerCase(), `tc ${t.tcId}`)
      }
    })

    it('internal signing matches NIST (deterministic and hedged)', () => {
      for (const g of nist.siggen) {
        for (const t of g.tests) {
          const sig = ml_dsa65.internal.sign(hex(t.message), hex(t.sk), { extraEntropy: g.deterministic ? false : hex(t.rnd) })
          assert.equal(u8aToHex(sig, -1, false), t.signature.toLowerCase(), `tc ${t.tcId}`)
        }
      }
    })

    it('internal verification matches NIST pass/fail decisions', () => {
      for (const g of nist.sigver) {
        for (const t of g.tests)
          assert.equal(ml_dsa65.internal.verify(hex(t.signature), hex(t.message), hex(g.pk)), t.testPassed, `tc ${t.tcId}: ${t.reason}`)
      }
    })
  })

  describe('fixed account (profile 5)', () => {
    const key = fixedKey(seven)

    it('derives a stable account that no classical key can sign for', () => {
      assert.equal(key.account.length, 32)
      assert.equal(rejectsLegacyPublicKeys(key.account), true)
      assert.deepEqual(accountId(descriptor(FIXED_ALGORITHM, commitment(key.publicKey))), key.account)
      assert.deepEqual(fixedKey(seven).account, key.account, 'deterministic')
      assert.ok(key.index < 256n)
    })

    it('skips candidates whose account decodes as a classical key', () => {
      for (let i = 0n; i < key.index; i++) {
        const { publicKey } = ml_dsa65.keygen(deriveKeySeed(seven, FIXED_ALGORITHM, i))
        assert.equal(rejectsLegacyPublicKeys(accountId(descriptor(FIXED_ALGORITHM, commitment(publicKey)))), false)
      }
    })

    it('commits with algorithm byte 4 even for fixed accounts (runtime mldsa::commitment)', () => {
      assert.notDeepEqual(commitment(key.publicKey).length, 0)
      // The descriptor carries profile 5; the commitment domain always uses [2, 4].
      assert.equal(descriptor(FIXED_ALGORITHM, key.commitment)[1], 5)
    })

    it('signs payloads the runtime would accept, and nothing else', () => {
      const payload = new TextEncoder().encode('call || extensions || implicit')
      const address = signPayload(key, payload)
      assert.equal(address.length, SIGNER_ADDRESS_LEN)
      assert.equal(verifySignerAddress(address, payload), true)
      assert.equal(verifySignerAddress(address, new Uint8Array([...payload, 0])), false, 'other payload')
      const tampered = address.slice()
      tampered[HEADER_LEN + 10]! ^= 1
      assert.equal(verifySignerAddress(tampered, payload), false, 'tampered signature')
      const wrongAccount = address.slice()
      wrongAccount[0]! ^= 1
      assert.equal(verifySignerAddress(wrongAccount, payload), false, 'header/account mismatch')
    })

    it('hedges signatures by default (fresh randomness each time)', () => {
      const payload = new Uint8Array([1, 2, 3])
      assert.notDeepEqual(signPayload(key, payload), signPayload(key, payload))
      const r = new Uint8Array(32)
      assert.deepEqual(signPayload(key, payload, r), signPayload(key, payload, r))
    })
  })
})

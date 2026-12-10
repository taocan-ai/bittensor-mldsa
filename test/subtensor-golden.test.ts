import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import { shake256 } from '@noble/hashes/sha3.js'
import { hexToU8a, u8aToHex } from '@polkadot/util'
import { encodeAddress } from '@polkadot/util-crypto'
import {
  accountId,
  commitment,
  deriveKeySeed,
  descriptor,
  FIXED_ALGORITHM,
  fixedKey,
  KEY_DOMAIN,
  masterFromMnemonic,
  signPayload,
  verifySignerAddress,
} from '../src/mldsa.js'
import { mldsaAccount } from '../src/polkadot.js'

// Golden vectors emitted by the Rust reference implementation (subtensor
// bittensor-core / subtensor-hashed); see `generatedBy` in the fixture.
const hex = (s: string) => hexToU8a(s.startsWith('0x') ? s : `0x${s}`)
const h = (b: Uint8Array) => u8aToHex(b, -1, false)
const golden = JSON.parse(readFileSync(new URL('./subtensor-golden.json', import.meta.url), 'utf8'))

describe('subtensor Rust reference vectors', () => {
  it('HKDF-SHA512 key seeds for profiles 4 and 5', () => {
    for (const v of golden.hkdf)
      assert.equal(h(deriveKeySeed(hex(v.master), v.profile, BigInt(v.index), v.role)), v.seed, `profile ${v.profile} index ${v.index}`)
  })

  it('commitment domain uses [VERSION, 4] for every profile, including fixed (5)', () => {
    assert.deepEqual(golden.commitmentDomainBytes, [2, 4])
    for (const w of golden.wallets) {
      const pk = hex(w.publicKey)
      assert.equal(h(commitment(pk)), w.commitment)
      // Sanity check that profile 5 is not used in the commitment domain.
      assert.notEqual(h(commitment(pk)), h(shake256(new Uint8Array([...KEY_DOMAIN, 2, 5, ...pk]), { dkLen: 64 })))
    }
  })

  for (const w of golden.wallets) {
    describe(`mnemonic "${w.mnemonic.split(' ').slice(0, 2).join(' ')}..." passphrase "${w.passphrase}"`, () => {
      const master = masterFromMnemonic(w.mnemonic, w.passphrase)
      const key = fixedKey(master)

      it('master seed, key index, public key, commitment, descriptor, account, SS58', () => {
        assert.equal(h(master), w.master)
        assert.equal(key.index.toString(), w.index)
        assert.equal(h(key.publicKey), w.publicKey)
        assert.equal(h(key.commitment), w.commitment)
        assert.equal(h(descriptor(FIXED_ALGORITHM, key.commitment)), w.descriptor)
        assert.equal(h(accountId(hex(w.descriptor))), w.account)
        assert.equal(h(key.account), w.account)
        assert.equal(encodeAddress(key.account, 42), w.ss58)
        if (w.passphrase === '')
          assert.equal(mldsaAccount(w.mnemonic).address, w.ss58)
      })

      it('deterministic signer address (randomness = 32 zero bytes) is byte-identical', () => {
        for (const s of w.signatures) {
          const address = signPayload(key, hex(s.payload), hex(s.randomness))
          assert.equal(h(address), s.signerAddress)
          assert.equal(verifySignerAddress(hex(s.signerAddress), hex(s.payload)), true)
        }
      })
    })
  }

  it('fixed account from master [7; 32] (upstream fixed_account_derivation_and_recovery_vector_is_stable)', () => {
    const f = golden.fixedFromSeed7
    const key = fixedKey(hex(f.master))
    assert.equal(key.index.toString(), f.index)
    assert.equal(h(key.account), f.account)
    assert.equal(h(descriptor(FIXED_ALGORITHM, key.commitment)), f.descriptor)
    assert.equal(encodeAddress(key.account, 42), f.ss58)
  })
})

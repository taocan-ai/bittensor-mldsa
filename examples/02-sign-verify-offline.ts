// Sign and verify a payload without a chain, with the same checks the runtime runs.
// Run: npx tsx examples/02-sign-verify-offline.ts
import assert from 'node:assert/strict'
import {
  falconFixedKey,
  fixedKey,
  masterFromMnemonic,
  newMnemonic,
  SIGNER_ADDRESS_LEN,
  signFalconPayload,
  signPayload,
  verifyFalconProof,
  verifySignerAddress,
} from '@taocan/bittensor-post-quantum'

const master = masterFromMnemonic(newMnemonic())
const payload = new TextEncoder().encode('any SCALE-encoded signing payload')

// ML-DSA-65: the signer address (header || signature) is the proof that goes in MultiAddress::Raw.
const key = fixedKey(master)
const proof = signPayload(key, payload)
assert.equal(proof.length, SIGNER_ADDRESS_LEN) // 5367
assert.equal(verifySignerAddress(proof, payload), true)
assert.equal(verifySignerAddress(proof, new Uint8Array([1])), false)

// Falcon-512: async, because the first call loads the WASM module.
const fkey = await falconFixedKey(master)
const fproof = await signFalconPayload(fkey, payload)
assert.equal(fproof.length, 1669)
assert.equal(await verifyFalconProof(fproof, payload), true)
assert.equal(await verifyFalconProof(fproof, new Uint8Array([1])), false)

console.log({ mldsaProofBytes: proof.length, falconProofBytes: fproof.length })

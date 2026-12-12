// Migrating from @taocan/bittensor-mldsa 0.1: only the import changes. The /mldsa entry
// point has the 0.1 API and never loads Falcon; same mnemonic, same address.
// Run: npx tsx examples/05-migrate-from-bittensor-mldsa.ts
import assert from 'node:assert/strict'
import * as root from '@taocan/bittensor-post-quantum'
import { mldsaAccount, signExtrinsic } from '@taocan/bittensor-post-quantum/mldsa' // was '@taocan/bittensor-mldsa'

const mnemonic = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art'
assert.equal(mldsaAccount(mnemonic).address, root.mldsaAccount(mnemonic).address)
assert.equal(mldsaAccount(mnemonic).address, '5CysN4n8t7rv69QJT7B1g1U7r6gK4weg1agY1MhSkxr49tNb')
assert.equal(signExtrinsic, root.signMldsaExtrinsic) // /mldsa's signExtrinsic is ML-DSA only
console.log('ok')

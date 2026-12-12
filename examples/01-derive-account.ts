// Derive a post-quantum Bittensor account from a 24-word mnemonic and get its SS58 address.
// Run: npx tsx examples/01-derive-account.ts
import assert from 'node:assert/strict'
import { falconAccount, FALCON1024_FIXED, mldsaAccount, newMnemonic } from '@taocan/bittensor-post-quantum'

// Public BIP39 test mnemonic. NEVER fund it. Use newMnemonic() for a real wallet.
const mnemonic = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art'

const mldsa = mldsaAccount(mnemonic) // ML-DSA-65, fixed key, profile 5
const falcon512 = await falconAccount(mnemonic) // Falcon-512, fixed key, profile 7
const falcon1024 = await falconAccount(mnemonic, { profile: FALCON1024_FIXED }) // profile 9

// The same addresses subtensor's Rust SDK (bittensor-core) derives for this mnemonic.
assert.equal(mldsa.address, '5CysN4n8t7rv69QJT7B1g1U7r6gK4weg1agY1MhSkxr49tNb')
assert.equal(falcon512.address, '5E4K2QqtgunUxVAq6H5aXPeVw3TSmRECei3voYM5zVNbpSYS')
assert.equal(falcon1024.address, '5GtkHzJ1aq8hrAzq3baviawc8tr8fPhwCrbdMiyLUo4R8kkG')

// A fresh wallet: 24 words is mandatory, 12-word mnemonics are rejected.
const fresh = mldsaAccount(newMnemonic())
assert.match(fresh.address, /^5/)
assert.throws(() => mldsaAccount(mnemonic.split(' ').slice(12).join(' ')), /24-word mnemonic/)

console.log({ mldsa: mldsa.address, falcon512: falcon512.address, falcon1024: falcon1024.address })

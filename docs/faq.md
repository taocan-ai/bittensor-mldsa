# FAQ: post-quantum Bittensor in TypeScript

Short answers about `@taocan/bittensor-post-quantum`. Every API named here is exported
by the package; the code is checked by `test/docs.test.ts` and `examples/`.

### How do I sign a Bittensor transaction with ML-DSA in TypeScript?

```ts
import { ApiPromise, WsProvider } from '@polkadot/api'
import { mldsaAccount, signExtrinsic } from '@taocan/bittensor-post-quantum'

const api = await ApiPromise.create({ provider: new WsProvider('wss://entrypoint-finney.opentensor.ai:443') })
const account = mldsaAccount(mnemonic) // 24-word mnemonic
const hex = await signExtrinsic(api, account, api.tx.balances.transferKeepAlive(dest, 1_000_000n))
await api.rpc.author.submitExtrinsic(hex)
```

### How do I sign a Bittensor transaction with Falcon?

Replace the account: `const account = await falconAccount(mnemonic)` (Falcon-512,
profile 7) or `await falconAccount(mnemonic, { profile: FALCON1024_FIXED })`
(Falcon-1024, profile 9). `signExtrinsic` is the same call.

### How do I make a post-quantum Bittensor wallet in JavaScript?

`newMnemonic()` returns 24 words. `mldsaAccount(mnemonic).address` (or
`(await falconAccount(mnemonic)).address`) is the SS58 address to fund.

### What is a subtensor hashed account?

subtensor's post-quantum account type. The 32-byte account id is
`blake2_256(domain || [2, profile] || commitment-to-public-key)`. Each transaction sends
the public key and signature as the sender (`MultiAddress::Raw`), and the runtime checks
both. Profiles: 5 ML-DSA-65, 6/7 Falcon-512 (rotating/fixed), 8/9 Falcon-1024
(rotating/fixed).

### Is ML-DSA the same as Dilithium? Is Falcon the same as FN-DSA?

ML-DSA is the NIST-standardized Dilithium (FIPS 204); this package uses ML-DSA-65.
Falcon is being standardized as FN-DSA (FIPS 206, not final). Bittensor and this package
use the original Falcon padded format, so a future FN-DSA wallet would be a different
profile with a different address.

### Will I get the same address as btcli / bittensor-core?

Yes, for the same mnemonic and the same profile. Tests check the Rust SDK's recovery
vectors. A different profile gives a different address.

### Why does a 12-word mnemonic fail?

Post-quantum wallets need 256 bits of entropy: a valid 24-word BIP39 mnemonic. The error
is `post-quantum wallets need a valid 24-word mnemonic`.

### Does it run on Cloudflare Workers, Deno or in the browser?

Browsers and bundlers: yes, no setup. Cloudflare Workers: yes; for Falcon import
`@taocan/bittensor-post-quantum/falcon.wasm` and call `setFalconWasm(wasm)` once. For
ML-DSA only, import `@taocan/bittensor-post-quantum/mldsa`. Deno is untested.

### Can I sign messages (not transactions)?

No. The package signs transactions (extrinsic payloads) only. `signPayload` and
`signFalconPayload` sign raw bytes, but they use the transaction domain, so they are not
a general message-signing API.

### Can I use it for hotkeys?

No. Only the transaction key role is implemented.

### Why are Falcon functions async?

The first Falcon call loads a WebAssembly build of `fn-dsa` 0.3.0, the backend the chain
uses. `@noble/post-quantum`'s Falcon derives different keys from the same seed, so it
cannot restore Bittensor Falcon wallets.

### How big are the transactions?

The proof replaces the 32-byte sender: 5367 bytes for ML-DSA-65, 1669 for Falcon-512,
3179 for Falcon-1024. A signed balance transfer is about 5.5 kB with ML-DSA and 1.8 kB
with Falcon-512.

### Is it audited?

No. It is an unaudited port tested against the SDK, NIST and Falcon known-answer vectors.
See [SECURITY.md](../SECURITY.md).

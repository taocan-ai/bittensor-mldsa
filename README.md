# @taocan/bittensor-post-quantum

> Formerly `@taocan/bittensor-post-quantum`. From 0.2.0 the package has this scheme-neutral
> name, because it now covers Falcon too. The API is unchanged for ML-DSA users: only
> the import name changes. See [MIGRATING.md](MIGRATING.md).

Post-quantum accounts and transaction signing for **Bittensor**, in TypeScript:
**ML-DSA-65** (FIPS 204) and **Falcon-512 / Falcon-1024**. It is byte-compatible with
subtensor's hashed-account schemes (profiles 5 to 9, runtime spec 502), so the addresses
and signatures match the Rust SDK and the chain accepts them.

- Derives the same account from a 24-word mnemonic as `bittensor-core`.
- Signs extrinsics for `@polkadot/api`. The proof travels as `MultiAddress::Raw`.
- Verified against the SDK's recovery vectors, NIST ML-DSA-65 vectors and the original
  Falcon known-answer vectors.
- ML-DSA is pure JS (`@noble/post-quantum`). Falcon runs the chain's own backend
  (`fn-dsa` 0.3.0) as a 158 kB WebAssembly module that is only loaded when used.

| Scheme | Profile | Public key | Signature | Proof on the wire | Registration |
| --- | --- | --- | --- | --- | --- |
| ML-DSA-65, fixed key | 5 | 1,952 B | 3,309 B | 5,367 B | none |
| Falcon-512, fixed key | 7 | 897 B | 666 B | 1,669 B | none |
| Falcon-1024, fixed key | 9 | 1,793 B | 1,280 B | 3,179 B | none |
| Falcon-512, rotating | 6 | 897 B | 666 B | 1,669 B | on chain, with a reserve |
| Falcon-1024, rotating | 8 | 1,793 B | 1,280 B | 3,179 B | on chain, with a reserve |

Each scheme and profile gives a **different address** for the same mnemonic. To restore
a wallet you need the mnemonic and the scheme it was created with.

## Install

```sh
npm i @taocan/bittensor-post-quantum @polkadot/api
```

## Usage

```ts
import { ApiPromise, WsProvider } from '@polkadot/api'
import { mldsaAccount, newMnemonic, signExtrinsic } from '@taocan/bittensor-post-quantum'

const mnemonic = newMnemonic() // 24 words; keep it secret
const account = mldsaAccount(mnemonic)
console.log(account.address) // fund this SS58 address

const api = await ApiPromise.create({ provider: new WsProvider('wss://entrypoint-finney.opentensor.ai:443') })
const tx = api.tx.balances.transferKeepAlive('5F...', 1_000_000n) // 0.001 TAO
const hex = await signExtrinsic(api, account, tx)
const hash = await api.rpc.author.submitExtrinsic(hex)
```

### Sign and verify without a chain

```ts
import { fixedKey, masterFromMnemonic, newMnemonic, signPayload, verifySignerAddress } from '@taocan/bittensor-post-quantum'

const key = fixedKey(masterFromMnemonic(newMnemonic()))
const payload = new TextEncoder().encode('any SCALE-encoded signing payload')

const signer = signPayload(key, payload) // 5367-byte signer address (header + signature)
console.log(verifySignerAddress(signer, payload)) // true, the same checks the runtime runs
console.log(verifySignerAddress(signer, new Uint8Array([1]))) // false
```

Low-level building blocks are exported too: `masterFromMnemonic`, `deriveKeySeed`,
`fixedKey`, `commitment`, `descriptor`, `accountId`, `header`, `signPayload`,
`verifySignerAddress`, and the domain constants.

### Entry points

One package, three ways in. All of them are tree-shakeable (`sideEffects: false`).

| Import | Contains | Falcon WASM in your bundle |
| --- | --- | --- |
| `@taocan/bittensor-post-quantum` | both schemes; `signExtrinsic` takes either account | only as a lazy chunk, loaded on the first Falcon call |
| `@taocan/bittensor-post-quantum/mldsa` | ML-DSA-65 only (the 0.1 API of `@taocan/bittensor-mldsa`) | never: this entry point does not import Falcon |
| `@taocan/bittensor-post-quantum/falcon` | Falcon-512/1024 only | yes (lazy), or your own module via `setFalconWasm` |

If you only use ML-DSA and your bundler cannot split lazy imports into a separate chunk
(a Cloudflare Worker is a single file), import from `/mldsa`. A test walks that entry
point's imports and fails if it ever reaches a Falcon file.

Minified with esbuild, `@polkadot/*` external: an ML-DSA-only bundle is 79 kB (28 kB
gzip), from `/mldsa` or from the root when you call `signMldsaExtrinsic`. A single-file
bundle that can sign with either scheme is 299 kB (126 kB gzip). With code splitting the
Falcon module is its own 217 kB chunk, fetched on the first Falcon call.

## Falcon

```ts
import { falconAccount, FALCON1024_FIXED, signExtrinsic } from '@taocan/bittensor-post-quantum'

const account = await falconAccount(mnemonic) // Falcon-512, fixed key (profile 7)
const big = await falconAccount(mnemonic, { profile: FALCON1024_FIXED }) // a different address

const tx = api.tx.balances.transferKeepAlive('5F...', 1_000_000n)
const hex = await signExtrinsic(api, account, tx) // same call as for ML-DSA
```

The Falcon functions are async because the first call loads the WASM module. Without a
chain:

```ts
import { falconFixedKey, masterFromMnemonic, signFalconPayload, verifyFalconProof } from '@taocan/bittensor-post-quantum'

const key = await falconFixedKey(masterFromMnemonic(mnemonic)) // or (master, FALCON1024_FIXED)
const proof = await signFalconPayload(key, payload) // 1669 bytes: header + signature
await verifyFalconProof(proof, payload) // true, the runtime's stateless checks
```

What to know before choosing Falcon:

- **Size.** A Falcon-512 proof is about a third of an ML-DSA-65 proof, so every
  transaction is smaller. Falcon-1024 sits in between and has a higher
  security level (NIST level 5; Falcon-512 is level 1, ML-DSA-65 is level 3).
- **It is original Falcon, not final FN-DSA.** The chain pins the original padded
  format. FIPS 206 is not final, and a future FN-DSA wallet will be a different
  profile with a different address.
- **Transactions only.** The chain has no arbitrary-message or HTTP-authentication
  signatures for Falcon accounts. This package does not offer message signing.
- **Rotating profiles (6 and 8)** are derived and signed correctly here (they are in
  the SDK vectors), but the account must first be registered on chain with
  `HashedAccounts` (a reserve applies, 0.2 TAO by default), and you must pass the
  generation the chain currently holds: `falconAccount(mnemonic, { profile: 6, generation })`.
  This package does not wrap registration or rotation calls. `verifyFalconProof` needs the
  chain's authority for rotating proofs, because such a proof is not self-authenticating.

### Loading the WASM module

Nothing to do in Node, browsers and bundlers: the module is embedded as base64 in a file
that is imported lazily, on the first Falcon call. ML-DSA-only users never load it, and
with the `/mldsa` entry point it is not in their bundle at all.

Cloudflare Workers do not allow compiling WASM from bytes at run time. Import the
module file (Wrangler compiles it at deploy time) and hand it over once:

```ts
import { setFalconWasm } from '@taocan/bittensor-post-quantum'
import wasm from '@taocan/bittensor-post-quantum/falcon.wasm'

setFalconWasm(wasm)
```

### Why WASM, and how it is built

Falcon key generation is not standardized bit for bit: two correct implementations turn
the same seed into different keys. The address is a hash of the public key, so only the
chain's backend, fed the chain's seed stream, restores the same wallet as `btcli`.
`@noble/post-quantum` has Falcon, but it derives other keys from the same seed. So
`wasm/src/lib.rs` compiles `fn-dsa` 0.3.0 itself (about 250 lines adapted from
subtensor's `falcon.rs`); the rest of the scheme is hashing and stays in TypeScript.

- On `wasm32`, `fn-dsa` uses its integer-only emulation of floating point, written to
  be constant-time. No hardware floating point is involved, so results do not depend
  on the CPU or the engine.
- The module has no imports, no heap and no generated bindings. Secrets are wiped
  from its memory after each call. Signing takes 32 bytes from `crypto.getRandomValues`
  and fails if that is missing; the backend mixes in the key seed and the message, and
  verifies each signature before returning it.
- `noble` stays in the tests as an independent implementation: it verifies our
  signatures, we verify its signatures, and both derive the same public key from our
  signing key.
- `scripts/build-wasm.sh` rebuilds `wasm/falcon.wasm` with a pinned toolchain
  (`wasm/rust-toolchain.toml`) and locked dependencies (`wasm/Cargo.lock`). CI rebuilds
  it on every push and before every release and fails unless the result is
  byte-identical to the committed file.

Constant-time behaviour in WASM depends on the engine's compiler, as it does for any
JavaScript cryptography. Do not sign in an environment where an attacker can measure
your signing time precisely.

## Scheme

```
master    = BIP39 seed(mnemonic)[0..32]
key seed  = HKDF-SHA512(salt "bittensor/ms/v2/derive", master, info SCALE(2, 5, role 0, u64 index))
            (the first index whose account isn't a valid Ed25519/Ristretto point)
commit    = SHAKE256("bittensor/ms/v2/key" || [2,4] || pk, 64)
account   = blake2_256("bittensor/ms/v2/account" || [2,5] || commit)
signature = ML-DSA-65.sign("bittensor/ms/v2/transaction" || header || payload, ctx "bittensor/ms/v2/tx")
```

Falcon uses the same structure with its own domains (`bittensor/falcon/v1/...`), the
profile inside the commitment, and a SHAKE256 transcript that Falcon signs; see the
header of `src/falcon.ts` for the exact bytes.

The chain can switch hashed (PQ) accounts off with `AdminUtils.HashedAccountsEnabled`.
Check it before you rely on them.

## Security

This is a port and has not been independently audited, and neither has the Falcon
backend's use here. Test it with small amounts first. Changing any derivation constant
changes the resulting addresses.

## License

Apache-2.0. Ported from [subtensor](https://github.com/RaoFoundation/subtensor), also
Apache-2.0. The WASM module contains [fn-dsa](https://github.com/pornin/rust-fn-dsa)
(Unlicense). See NOTICE and `licenses/` for the full texts. Built for and used by [taocan](https://taocan.ai), the Bittensor trading bot for Telegram.

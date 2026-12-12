# AGENTS.md: @taocan/bittensor-post-quantum

Instructions for AI coding agents that work **with** this package (in someone's app) or
**in** this repository. Every snippet below is a trimmed copy of a file in
[`examples/`](examples) that CI runs against the built package.

## What it is

TypeScript library for post-quantum Bittensor accounts: **ML-DSA-65** (FIPS 204,
profile 5) and **Falcon-512 / Falcon-1024** (profiles 6 to 9). It derives accounts from
a 24-word mnemonic exactly like subtensor's Rust SDK `bittensor-core`, and signs
subtensor extrinsics for `@polkadot/api` ("hashed accounts"). Unaudited.

## Install

```sh
npm i @taocan/bittensor-post-quantum @polkadot/api
```

ESM only, Node >= 20. `@polkadot/api` is an optional peer dependency, needed only for
extrinsic signing.

| Import | Use when |
| --- | --- |
| `@taocan/bittensor-post-quantum` | both schemes; `signExtrinsic` takes either account |
| `@taocan/bittensor-post-quantum/mldsa` | ML-DSA only; never bundles the Falcon WASM |
| `@taocan/bittensor-post-quantum/falcon` | Falcon only |
| `@taocan/bittensor-post-quantum/falcon.wasm` | the raw WASM file (Cloudflare Workers) |

## Canonical tasks

### 1. Derive an account from a mnemonic and get its SS58 address

```ts
import { falconAccount, FALCON1024_FIXED, mldsaAccount, newMnemonic } from '@taocan/bittensor-post-quantum'

const mnemonic = newMnemonic() // 24 words. Store it, and which scheme you used.
const mldsa = mldsaAccount(mnemonic) // sync; ML-DSA-65, profile 5
const falcon = await falconAccount(mnemonic) // async; Falcon-512, profile 7
const falcon1024 = await falconAccount(mnemonic, { profile: FALCON1024_FIXED }) // profile 9
console.log(mldsa.address, falcon.address, falcon1024.address) // three different SS58 addresses
```

Each scheme/profile gives a different address for the same mnemonic. Test mnemonic
`abandon x23 art` gives ML-DSA `5CysN4n8t7rv69QJT7B1g1U7r6gK4weg1agY1MhSkxr49tNb` and
Falcon-512 `5E4K2QqtgunUxVAq6H5aXPeVw3TSmRECei3voYM5zVNbpSYS` (never fund these).

### 2. Sign and submit an extrinsic with @polkadot/api

```ts
import { ApiPromise, WsProvider } from '@polkadot/api'
import { mldsaAccount, signExtrinsic } from '@taocan/bittensor-post-quantum'

const api = await ApiPromise.create({ provider: new WsProvider('wss://entrypoint-finney.opentensor.ai:443') })
const account = mldsaAccount(mnemonic)
const tx = api.tx.balances.transferKeepAlive(dest, 1_000_000n) // amounts in RAO: 1 TAO = 1e9 RAO
const hex = await signExtrinsic(api, account, tx, { mortalBlocks: 64 }) // options: tip, mortalBlocks
const hash = await api.rpc.author.submitExtrinsic(hex)
```

Works for any call (`api.tx.subtensorModule.addStake(...)`, etc.) and for Falcon accounts
unchanged. Testnet: `wss://test.finney.opentensor.ai:443`.

### 3. Sign and verify without a chain

```ts
import { falconFixedKey, fixedKey, masterFromMnemonic, signFalconPayload, signPayload, verifyFalconProof, verifySignerAddress } from '@taocan/bittensor-post-quantum'

const master = masterFromMnemonic(mnemonic)
const proof = signPayload(fixedKey(master), payload) // ML-DSA: 5367 bytes
verifySignerAddress(proof, payload) // true

const fproof = await signFalconPayload(await falconFixedKey(master), payload) // Falcon-512: 1669 bytes
await verifyFalconProof(fproof, payload) // true
```

### 4. Falcon on Cloudflare Workers (precompiled WASM)

```ts
import { falconAccount, setFalconWasm } from '@taocan/bittensor-post-quantum'
import wasm from '@taocan/bittensor-post-quantum/falcon.wasm' // Wrangler compiles it at deploy time

setFalconWasm(wasm) // once, before the first Falcon call

export default {
  async fetch(_req: Request, env: { MNEMONIC: string }) {
    return Response.json({ address: (await falconAccount(env.MNEMONIC)).address })
  },
}
```

ML-DSA-only Workers: import from `/mldsa` and skip this entirely.

### 5. Migrate from @taocan/bittensor-mldsa

```diff
-import { mldsaAccount, signExtrinsic } from '@taocan/bittensor-mldsa'
+import { mldsaAccount, signExtrinsic } from '@taocan/bittensor-post-quantum/mldsa'
```

Same API, same addresses, same signatures. See [MIGRATING.md](MIGRATING.md).

## Pitfalls

- **24-word mnemonic required.** 12-word phrases throw
  `post-quantum wallets need a valid 24-word mnemonic`. Use `newMnemonic()`.
- **The address depends on the scheme and profile.** Persist both with the mnemonic, or
  the user's funds look "missing" on restore.
- **Only transaction keys (role 0).** There is no hotkey or other role derivation here;
  hotkeys stay whatever your subnet tooling uses.
- **Falcon is async** (it loads WASM on first use); ML-DSA is sync. `await` Falcon calls.
- **WASM loading.** Node, browsers and bundlers need nothing. Cloudflare Workers must
  call `setFalconWasm(wasm)` with the `/falcon.wasm` import before the first Falcon call.
- **Nonce.** `signExtrinsic` reads `system.accountNextIndex` each time. Submit (or wait
  for the pool) before signing the next transaction from the same account, or two
  extrinsics get the same nonce.
- **Era.** Extrinsics are mortal; a signed hex is valid only for `mortalBlocks` blocks
  (default from `api.derive.tx.signingInfo`). Sign right before submitting.
- **Rotating Falcon profiles (6, 8)** need on-chain registration first, and the current
  `generation`. Prefer fixed profiles 5, 7, 9.
- **Feature switch.** The chain can disable PQ accounts via
  `AdminUtils.HashedAccountsEnabled`; check it (`api.query.adminUtils.hashedAccountsEnabled()`).
- ML-DSA signatures are randomized (hedged): signing twice gives different bytes. Pass
  `randomness` to `signPayload` only for test vectors.

## Do NOT

- Do not use `tx.signAndSend`, `@polkadot/keyring` or `api.sign` with these accounts. Use
  `signExtrinsic` and submit the returned hex.
- Do not use `@noble/post-quantum`'s Falcon to derive Bittensor Falcon keys: it gives
  different keys (and addresses) from the same seed.
- Do not invent APIs: there is no `signMessage`, no keyring pair, no `fromSeed`, no
  `transfer` helper, no registration helper. Check `llms-full.txt`.
- Do not log, print or commit mnemonics, `seed`, or `secretKey` fields.
- Do not claim the package is audited. It is not.
- Do not use the `abandon ... art` test mnemonic for real funds.

## Working in this repository

```sh
npm ci
npm run build      # embeds the WASM, compiles src/ to dist/ (with .d.ts and maps)
npm test           # unit tests, SDK/NIST/KAT vectors, docs snippet checks
npm run examples   # runs examples/ against dist/; set BITTENSOR_WS for the chain example
```

- Never change a derivation or domain constant: it changes users' addresses.
- `wasm/falcon.wasm` must stay byte-identical to `scripts/build-wasm.sh` output (CI checks).
- `/mldsa` must not import any Falcon file (a test walks the import graph).
- Every public export needs TSDoc; docs code must use real exports (`test/docs.test.ts`).

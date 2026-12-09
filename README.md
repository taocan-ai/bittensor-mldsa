# @taocan/bittensor-mldsa

Post-quantum **ML-DSA-65** (FIPS 204) accounts and transaction signing for **Bittensor**,
in TypeScript. It is byte-compatible with subtensor's fixed-key ML-DSA scheme (profile 5,
runtime spec 499+), so the addresses and signatures match the Rust SDK and the chain
accepts them.

- Derives the same account from a 24-word mnemonic as `bittensor-core`.
- Signs extrinsics for `@polkadot/api`. The signer is `MultiAddress::Raw`, 5367 bytes.
- Verified against NIST ML-DSA-65 vectors and accepted by the live Bittensor runtime.
- Pure JS: uses `@noble/post-quantum`, with no WASM or native code.

## Install

```sh
npm i @taocan/bittensor-mldsa @polkadot/api
```

## Usage

```ts
import { ApiPromise, WsProvider } from '@polkadot/api'
import { mldsaAccount, newMnemonic, signExtrinsic } from '@taocan/bittensor-mldsa'

const mnemonic = newMnemonic() // 24 words; keep it secret
const account = mldsaAccount(mnemonic)
console.log(account.address) // fund this SS58 address

const api = await ApiPromise.create({ provider: new WsProvider('wss://entrypoint-finney.opentensor.ai:443') })
const tx = api.tx.balances.transferKeepAlive('5F...', 1_000_000n) // 0.001 TAO
const hex = await signExtrinsic(api, account, tx)
const hash = await api.rpc.author.submitExtrinsic(hex)
```

Low-level building blocks are exported too: `masterFromMnemonic`, `deriveKeySeed`,
`fixedKey`, `commitment`, `descriptor`, `accountId`, `header`, `signPayload`,
`verifySignerAddress`, and the domain constants.

## Scheme

```
master    = BIP39 seed(mnemonic)[0..32]
key seed  = HKDF-SHA512(salt "bittensor/ms/v2/derive", master, info SCALE(2, 5, role 0, u64 index))
            (the first index whose account isn't a valid Ed25519/Ristretto point)
commit    = SHAKE256("bittensor/ms/v2/key" || [2,4] || pk, 64)
account   = blake2_256("bittensor/ms/v2/account" || [2,5] || commit)
signature = ML-DSA-65.sign("bittensor/ms/v2/transaction" || header || payload, ctx "bittensor/ms/v2/tx")
```

The chain can switch hashed (PQ) accounts off with `AdminUtils.HashedAccountsEnabled`.
Check it before you rely on them.

## Security

This is a port and has not been independently audited. Test it with small amounts
first. Changing any derivation constant changes the resulting addresses.

## License

Apache-2.0. Ported from [subtensor](https://github.com/RaoFoundation/subtensor), also
Apache-2.0; see NOTICE. Built for and used by [taocan](https://taocan.ai), the Bittensor trading bot for Telegram.

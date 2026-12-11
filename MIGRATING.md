# Migrating from @taocan/bittensor-mldsa

`@taocan/bittensor-mldsa` 0.1.x is now `@taocan/bittensor-post-quantum` (0.2.0 and
later). The name changed because the package also signs with Falcon-512 and Falcon-1024.

## ML-DSA users: only the import name changes

The API is unchanged. Every export of 0.1.x exists under the same name and with the same
signature, and the same mnemonic gives the same address and the same signatures.

```sh
npm rm @taocan/bittensor-mldsa
npm i @taocan/bittensor-post-quantum
```

```diff
-import { mldsaAccount, newMnemonic, signExtrinsic } from '@taocan/bittensor-mldsa'
+import { mldsaAccount, newMnemonic, signExtrinsic } from '@taocan/bittensor-post-quantum/mldsa'
```

Use the `/mldsa` entry point if you only need ML-DSA: it does not import Falcon, so the
Falcon WebAssembly module never reaches your bundle. The package root works too and
exports the same names plus Falcon; there the module is a lazy chunk that is loaded only
on the first Falcon call.

Two details:

- `signExtrinsic` from the package root also accepts a Falcon account. From `/mldsa` it
  takes an ML-DSA account only, as in 0.1.x.
- The error for a bad mnemonic now reads "post-quantum wallets need a valid 24-word
  mnemonic" (it said "ML-DSA wallets"). Change any code that matches on the old text.

`@taocan/bittensor-mldsa` 0.1.x stays on npm and keeps working. It gets no new
versions.

## Adding Falcon

See "Falcon" in the [README](README.md). On Cloudflare Workers, pass the compiled module
once with `setFalconWasm`.

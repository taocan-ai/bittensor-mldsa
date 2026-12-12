// Falcon with a precompiled WebAssembly.Module, as on Cloudflare Workers, which forbid
// compiling WASM from bytes at run time. In a Worker the module comes from
//   import wasm from '@taocan/bittensor-post-quantum/falcon.wasm'
// (Wrangler compiles it at deploy time). Here Node compiles the same shipped file.
// Run: npx tsx examples/04-falcon-precompiled-wasm.ts
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { createRequire } from 'node:module'
import { falconAccount, setFalconWasm } from '@taocan/bittensor-post-quantum/falcon'

const path = createRequire(import.meta.url).resolve('@taocan/bittensor-post-quantum/falcon.wasm')
const wasm = await WebAssembly.compile(await readFile(path))

setFalconWasm(wasm) // once, before the first Falcon call

const mnemonic = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art'
const account = await falconAccount(mnemonic)
assert.equal(account.address, '5E4K2QqtgunUxVAq6H5aXPeVw3TSmRECei3voYM5zVNbpSYS')
console.log({ falcon512: account.address })

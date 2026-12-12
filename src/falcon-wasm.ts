/**
 * Loader for the Falcon WASM module (wasm/falcon.wasm, built from the Rust crate in
 * wasm/ by scripts/build-wasm.sh).
 *
 * The module is only fetched and compiled on the first Falcon call, so ML-DSA users
 * never pay for it. By default the bytes come from a lazily imported module that
 * embeds them as base64, which works in Node, browsers and bundlers with no setup.
 *
 * Runtimes that forbid compiling WASM from bytes at run time (Cloudflare Workers) must
 * hand over a precompiled module once, before the first Falcon call:
 *
 *   import wasm from '@taocan/bittensor-post-quantum/falcon.wasm'
 *   setFalconWasm(wasm)
 */
/** Exports of the Falcon WASM module. Internal; exposed for advanced embedders. */
export interface FalconWasm {
  memory: WebAssembly.Memory
  falcon_io: () => number
  falcon_io_len: () => number
  falcon_wipe: () => void
  falcon_keygen: (profile: number) => number
  falcon_sign: (profile: number) => number
  falcon_verify: (profile: number, messageLen: number) => number
}

/** What {@link setFalconWasm} accepts: a compiled module or the raw `falcon.wasm` bytes. */
export type FalconWasmSource = WebAssembly.Module | Uint8Array | ArrayBuffer

let source: FalconWasmSource | undefined
let loaded: Promise<FalconWasm> | undefined

/**
 * Use this compiled module (or these bytes) instead of the embedded copy. Call it once,
 * before the first Falcon call. Required on Cloudflare Workers, which forbid compiling
 * WASM from bytes at run time; not needed in Node, browsers or bundlers.
 *
 * @example
 * ```ts
 * import { setFalconWasm } from '@taocan/bittensor-post-quantum'
 * import wasm from '@taocan/bittensor-post-quantum/falcon.wasm' // Wrangler compiles it
 * setFalconWasm(wasm)
 * ```
 */
export function setFalconWasm(wasm: FalconWasmSource): void {
  source = wasm
  loaded = undefined
}

async function instantiate(): Promise<FalconWasm> {
  // Awaited so an embedder may swap in a bytes module that reads the file instead.
  const src = source ?? await (await import('./falcon-wasm-bytes.js')).falconWasmBytes()
  const instance = src instanceof WebAssembly.Module
    ? await WebAssembly.instantiate(src, {})
    : (await WebAssembly.instantiate(src as BufferSource, {})).instance
  const wasm = instance.exports as unknown as FalconWasm
  if (typeof wasm.falcon_keygen !== 'function' || wasm.falcon_io_len() < 4096)
    throw new Error('not the Falcon WASM module')
  return wasm
}

/** The instantiated module. Loads it on first use; a failed load can be retried. */
export function falconWasm(): Promise<FalconWasm> {
  loaded ??= instantiate().catch((error) => {
    loaded = undefined
    throw error
  })
  return loaded
}

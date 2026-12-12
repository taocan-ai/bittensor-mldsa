import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import * as falconEntry from '../src/falcon-entry.js'
import * as root from '../src/index.js'
import * as mldsaEntry from '../src/mldsa-entry.js'
import * as mldsa from '../src/mldsa.js'

const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'))

/** Every local file reachable from `entry` through static or dynamic imports. */
function reachable(entry: string): Set<string> {
  const seen = new Set<string>()
  const walk = (file: string) => {
    if (seen.has(file))
      return
    seen.add(file)
    const text = readFileSync(new URL(`../src/${file}`, import.meta.url), 'utf8')
    for (const m of text.matchAll(/(?:from|import)\s*\(?\s*'\.\/([\w-]+)\.js'/g)) {
      // `import type` and `export type` lines are erased by the compiler.
      const line = text.slice(text.lastIndexOf('\n', m.index) + 1, m.index)
      if (!/^\s*(?:import|export)\s+type\b/.test(line))
        walk(`${m[1]}.ts`)
    }
  }
  walk(entry)
  return seen
}

describe('entry points', () => {
  it('package.json exports the root, /mldsa, /falcon and the WASM file', () => {
    assert.equal(pkg.name, '@taocan/bittensor-post-quantum')
    assert.deepEqual(Object.keys(pkg.exports), ['.', './mldsa', './falcon', './falcon.wasm'])
    assert.equal(pkg.sideEffects, false)
  })

  it('/mldsa never reaches a Falcon file, so the WASM cannot end up in an ML-DSA bundle', () => {
    const files = [...reachable('mldsa-entry.ts')].sort()
    assert.deepEqual(files, ['extrinsic.ts', 'mldsa-entry.ts', 'mldsa.ts', 'polkadot-mldsa.ts'])
  })

  it('the root and /falcon reach the WASM bytes only through the lazy import', () => {
    for (const entry of ['index.ts', 'falcon-entry.ts']) {
      const files = reachable(entry)
      assert.ok(files.has('falcon-wasm.ts'), entry)
    }
    const loader = readFileSync(new URL('../src/falcon-wasm.ts', import.meta.url), 'utf8')
    assert.match(loader, /await import\('\.\/falcon-wasm-bytes\.js'\)/)
    assert.doesNotMatch(loader, /^import .*falcon-wasm-bytes/m)
  })

  it('/mldsa has every export of @taocan/bittensor-mldsa 0.1 (mldsa.ts, mldsaAccount, signExtrinsic)', () => {
    for (const name of [...Object.keys(mldsa), 'mldsaAccount', 'signExtrinsic']) {
      assert.ok(name in mldsaEntry, `/mldsa lacks ${name}`)
      assert.ok(name in root, `root lacks ${name}`)
    }
    assert.equal(mldsaEntry.signExtrinsic, root.signMldsaExtrinsic)
  })

  it('/falcon has the Falcon API and no ML-DSA signer', () => {
    for (const name of ['falconAccount', 'falconFixedKey', 'signFalconPayload', 'verifyFalconProof', 'setFalconWasm', 'signExtrinsic', 'newMnemonic', 'masterFromMnemonic'])
      assert.ok(name in falconEntry, `/falcon lacks ${name}`)
    assert.ok(!('mldsaAccount' in falconEntry))
    assert.equal(falconEntry.signExtrinsic, root.signFalconExtrinsic)
  })
})

// Docs can't rot: every name imported from this package in a ```ts block of the docs must
// be exported by that entry point, and llms-full.txt must mention every runtime export.
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import * as falconEntry from '../src/falcon-entry.js'
import * as root from '../src/index.js'
import * as mldsaEntry from '../src/mldsa-entry.js'

const read = (f: string) => readFileSync(new URL(`../${f}`, import.meta.url), 'utf8')
const docs = ['README.md', 'AGENTS.md', 'MIGRATING.md', 'llms.txt', 'llms-full.txt',
  ...readdirSync(new URL('../docs', import.meta.url)).filter(f => f.endsWith('.md')).map(f => `docs/${f}`)]
const entries: Record<string, object> = { '': root, '/mldsa': mldsaEntry, '/falcon': falconEntry }
const typeOnly = new Set(['FalconAccount', 'FalconAccountOptions', 'MldsaAccount', 'SignOptions', 'FalconWasmSource', 'FixedKey', 'FalconKey', 'FalconProfile', 'FalconProof', 'FalconAuthority', 'FalconParams', 'FalconKeypair'])

describe('docs', () => {
  for (const file of docs) {
    it(`${file}: imports name real exports`, () => {
      const blocks = [...read(file).matchAll(/```(?:ts|diff)\n([\s\S]*?)```/g)].map(m => m[1]!)
      for (const block of blocks) {
        for (const m of block.matchAll(/^[+]?import\s+(?:type\s+)?\{([^}]+)\}\s+from\s+'@taocan\/bittensor-post-quantum(\/mldsa|\/falcon)?'/gm)) {
          const mod = entries[m[2] ?? '']!
          for (const name of m[1]!.split(',').map(s => s.trim()).filter(Boolean))
            assert.ok(name in mod || typeOnly.has(name), `${file}: ${name} is not exported by @taocan/bittensor-post-quantum${m[2] ?? ''}`)
        }
      }
    })
  }

  it('llms-full.txt mentions every runtime export', () => {
    const text = read('llms-full.txt')
    for (const name of Object.keys(root))
      assert.ok(text.includes(name), `llms-full.txt is missing ${name}`)
  })

  it('llms.txt, llms-full.txt and AGENTS.md ship in the npm tarball', () => {
    const files: string[] = JSON.parse(read('package.json')).files
    for (const f of ['llms.txt', 'llms-full.txt', 'AGENTS.md'])
      assert.ok(files.includes(f), f)
  })
})

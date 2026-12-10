import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'
import { hexToU8a, u8aToHex } from '@polkadot/util'

// NIST ACVP ML-DSA-65 external/pure vectors with non-empty context strings. These
// exercise the exact noble call path src/mldsa.ts uses: ml_dsa65.sign/verify with
// `context` (FIPS 204 Algorithms 2 and 3), not the internal (no-context) interface.
const hex = (s: string) => hexToU8a(s.startsWith('0x') ? s : `0x${s}`)
const acvp = JSON.parse(readFileSync(new URL('./acvp-mldsa65-context.json', import.meta.url), 'utf8'))

describe('ML-DSA-65 with context strings (NIST ACVP external/pure)', () => {
  it('fixture covers non-empty contexts, including the 255-byte maximum', () => {
    const all = [...acvp.siggen.flatMap((g: any) => g.tests), ...acvp.sigver.tests]
    assert.ok(all.every((t: any) => t.context.length > 0))
    assert.ok(all.some((t: any) => t.context.length === 510))
    assert.ok(acvp.siggen.some((g: any) => g.deterministic) && acvp.siggen.some((g: any) => !g.deterministic))
    assert.ok(acvp.sigver.tests.some((t: any) => t.testPassed) && acvp.sigver.tests.some((t: any) => !t.testPassed))
  })

  it('sign(message, sk, { context }) matches NIST (deterministic and hedged)', () => {
    for (const g of acvp.siggen) {
      assert.equal(g.signatureInterface, 'external')
      assert.equal(g.preHash, 'pure')
      for (const t of g.tests) {
        const sig = ml_dsa65.sign(hex(t.message), hex(t.sk), {
          context: hex(t.context),
          extraEntropy: g.deterministic ? false : hex(t.rnd),
        })
        assert.equal(u8aToHex(sig, -1, false), t.signature.toLowerCase(), `tg ${g.tgId} tc ${t.tcId}`)
        assert.equal(ml_dsa65.verify(sig, hex(t.message), hex(t.pk), { context: hex(t.context) }), true, `tc ${t.tcId}`)
        assert.equal(ml_dsa65.verify(sig, hex(t.message), hex(t.pk)), false, `tc ${t.tcId}: context must be bound`)
      }
    }
  })

  it('verify(sig, message, pk, { context }) matches NIST pass/fail decisions', () => {
    for (const t of acvp.sigver.tests)
      assert.equal(ml_dsa65.verify(hex(t.signature), hex(t.message), hex(t.pk), { context: hex(t.context) }), t.testPassed, `tc ${t.tcId}: ${t.reason}`)
  })
})

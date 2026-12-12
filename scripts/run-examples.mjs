// Runs every examples/NN-*.ts against the built package (npm run build first), so the
// snippets in the docs cannot rot. examples/03 needs BITTENSOR_WS, otherwise it skips.
import { execFileSync } from 'node:child_process'
import { readdirSync } from 'node:fs'

const files = readdirSync('examples').filter(f => /^\d\d-.*\.ts$/.test(f)).sort()
for (const f of files) {
  console.log(`== examples/${f}`)
  execFileSync(process.execPath, ['--import', 'tsx', `examples/${f}`], { stdio: 'inherit' })
}

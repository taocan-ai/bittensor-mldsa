// Cloudflare Worker sketch (type-level example; see 04-falcon-precompiled-wasm.ts for the
// runnable equivalent). Wrangler turns the .wasm import into a compiled WebAssembly.Module.
import { falconAccount, setFalconWasm } from '@taocan/bittensor-post-quantum'
// @ts-expect-error resolved by Wrangler at build time
import wasm from '@taocan/bittensor-post-quantum/falcon.wasm'

setFalconWasm(wasm)

export default {
  async fetch(_req: Request, env: { MNEMONIC: string }): Promise<Response> {
    const account = await falconAccount(env.MNEMONIC)
    return Response.json({ address: account.address })
  },
}

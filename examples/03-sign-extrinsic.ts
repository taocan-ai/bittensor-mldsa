// Sign a Bittensor extrinsic with @polkadot/api. Builds and checks the signed hex; it
// does NOT submit (the test account has no funds).
// Needs a node: BITTENSOR_WS=wss://test.finney.opentensor.ai:443 npx tsx examples/03-sign-extrinsic.ts
import assert from 'node:assert/strict'
import { ApiPromise, WsProvider } from '@polkadot/api'
import { falconAccount, mldsaAccount, signExtrinsic, SIGNER_ADDRESS_LEN } from '@taocan/bittensor-post-quantum'

const url = process.env.BITTENSOR_WS
if (!url) {
  console.log('skipped: set BITTENSOR_WS to a subtensor node, e.g. wss://test.finney.opentensor.ai:443')
  process.exit(0)
}

const mnemonic = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art'
const api = await ApiPromise.create({ provider: new WsProvider(url), noInitWarn: true })
try {
  // Hashed (post-quantum) accounts can be switched off by governance. Check first.
  const enabled = await api.query.adminUtils?.hashedAccountsEnabled?.()
  console.log('HashedAccountsEnabled:', enabled?.toString() ?? 'storage item not found')

  const account = mldsaAccount(mnemonic)
  const tx = api.tx.balances.transferKeepAlive(account.address, 1_000_000n) // 0.001 TAO (9 decimals)
  const hex = await signExtrinsic(api, account, tx, { mortalBlocks: 64 })

  // The signer is MultiAddress::Raw carrying the whole post-quantum proof.
  const decoded = api.createType('Extrinsic', hex)
  assert.equal(decoded.signer.type, 'Raw')
  assert.equal(decoded.signer.value.toU8a(true).length, SIGNER_ADDRESS_LEN)

  // Same call for Falcon: signExtrinsic from the package root takes either account.
  const falcon = await falconAccount(mnemonic)
  const fhex = await signExtrinsic(api, falcon, api.tx.balances.transferKeepAlive(falcon.address, 1_000_000n))
  assert.equal(api.createType('Extrinsic', fhex).signer.value.toU8a(true).length, 1669)

  // To broadcast a funded account's transaction:
  //   const hash = await api.rpc.author.submitExtrinsic(hex)
  console.log({ mldsaExtrinsicBytes: (hex.length - 2) / 2, falconExtrinsicBytes: (fhex.length - 2) / 2 })
}
finally {
  await api.disconnect()
}

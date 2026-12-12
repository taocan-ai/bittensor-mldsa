# Security policy

## Status

`@taocan/bittensor-post-quantum` has **not been independently audited**, and neither has
its use of the Falcon backend (`fn-dsa` 0.3.0 compiled to WebAssembly). It is a port of
subtensor's post-quantum account code, tested against the Rust SDK's recovery vectors,
NIST ML-DSA-65 vectors and the original Falcon known-answer vectors. Test with small
amounts first.

Constant-time behaviour in WebAssembly and JavaScript depends on the engine. Do not sign
where an attacker can measure your signing time precisely.

## Supported versions

Only the latest `0.x` release gets fixes. `@taocan/bittensor-mldsa` 0.1.x gets none;
migrate (see MIGRATING.md).

## Reporting a vulnerability

Do not put vulnerability details in a public issue. Use GitHub's private vulnerability
reporting (the repository's Security tab, "Report a vulnerability"). If that is not
available, open an issue that only asks for a private contact, without details. Include
the affected version, a description and, if possible, a reproduction. Never include real
mnemonics or keys.

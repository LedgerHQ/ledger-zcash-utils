---
"@ledgerhq/zcash-utils": minor
---

`finalizeTransaction` takes an optional `network`, the one passed to `buildTransaction`. With it, a PCZT built for another network is refused, and a regtest build that pays a unified address finalizes: without it, the network is read from the PCZT's coin type, which cannot tell regtest from testnet, so the regtest address recorded on the output is refused.

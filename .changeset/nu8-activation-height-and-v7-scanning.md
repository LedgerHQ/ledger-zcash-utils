---
"@ledgerhq/zcash-utils": minor
---

Support NU8: scan v7 (ZIP 248) transactions, with the fee they commit to, and accept `nu8ActivationHeight` on `buildTransaction` and `buildIronwoodTransaction` to build under the NU8 consensus branch id from a height the package does not carry. `RegtestActivationHeightsJs` gains `nu8`.

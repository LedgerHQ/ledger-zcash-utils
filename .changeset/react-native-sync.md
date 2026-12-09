---
"@ledgerhq/zcash-utils": minor
---

Expose the rest of the read path in `@ledgerhq/zcash-utils-react-native`: chunked scans (`syncStart`, `syncFinish`, `syncCancel` and `syncFree`, with the scan handle passed as a decimal string), `findBlockHeight` and `transactionDetails`. The desktop packages are unchanged.

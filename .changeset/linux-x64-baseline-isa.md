---
"@ledgerhq/zcash-utils": patch
---

Compile Linux x86_64 C dependencies with `-march=x86-64 -mtune=generic`, so the addon does not emit unguarded AVX/AVX2 instructions and crash with `SIGILL` (exit code 132) on pre-Haswell or non-AVX2 CPUs.

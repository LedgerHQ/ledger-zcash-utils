#!/usr/bin/env bash
# Check that GCC-compiled C functions in a Linux x86_64 binary stay on the
# baseline x86-64 ISA and do not emit unguarded AVX/AVX2/BMI2 instructions
# (which Ubuntu 26.04's amd64v3 GCC default otherwise generates, causing
# SIGILL / exit 132 on pre-Haswell or non-AVX2 CPUs).
#
#   ./scripts/check-linux-x64-isa.sh <binary>
set -euo pipefail

binary="${1:?usage: check-linux-x64-isa.sh <binary>}"

if [[ ! -f "$binary" ]]; then
  echo "error: file not found: $binary" >&2
  exit 1
fi

python3 - "$binary" <<'PY'
import re
import subprocess
import sys

binary = sys.argv[1]
proc = subprocess.Popen(
    ["objdump", "-d", "--no-show-raw-insn", "-j", ".text", binary],
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    text=True,
)

# Non-baseline x86-64 instructions introduced by -march=x86-64-v2 / x86-64-v3.
# Runtime CPUID-dispatched assembly (ring perlasm, Rust #[target_feature] SIMD)
# does not start with GCC's -fcf-protection `endbr64` prologue.
non_baseline_re = re.compile(
    r"\b("
    r"v[a-z0-9]+|"
    r"shlx|shrx|sarx|rorx|bzhi|andn|blsi|blsmsk|blsr|mulx|tzcnt|lzcnt|"
    r"adcx|adox|popcnt|movbe|crc32|pshufb|palignr|pmulld|ptest"
    r")\b"
)

in_c_func = False
func_start = None
func_insns = []
offending = []
c_funcs_total = 0

def flush():
    if not func_insns:
        return
    bad = [ins for ins in func_insns if non_baseline_re.search(ins)]
    if bad:
        offending.append((func_start, bad[:5]))

assert proc.stdout is not None
for line in proc.stdout:
    m = re.match(r"^\s*([0-9a-f]+):\s+([a-z0-9]+)(.*)", line)
    if not m:
        continue
    addr, mnem, rest = m.group(1), m.group(2), m.group(3)
    if mnem == "endbr64":
        if in_c_func:
            flush()
        c_funcs_total += 1
        in_c_func = True
        func_start = addr
        func_insns = []
    elif in_c_func:
        func_insns.append(f"{addr}: {mnem}{rest}")
        if mnem in ("ret", "retq"):
            flush()
            in_c_func = False

if in_c_func:
    flush()

stderr = proc.stderr.read() if proc.stderr else ""
rc = proc.wait()
if rc != 0:
    print(f"::error::objdump failed on {binary}: {stderr.strip()}", file=sys.stderr)
    sys.exit(1)

if c_funcs_total == 0:
    print(
        f"::error::no GCC endbr64 functions found in {binary}; ISA check cannot verify C objects",
        file=sys.stderr,
    )
    sys.exit(1)

if offending:
    print(
        f"::error::{binary} contains {len(offending)}/{c_funcs_total} GCC C functions "
        f"with non-baseline x86-64 instructions",
        file=sys.stderr,
    )
    for start, sample in offending[:10]:
        print(f"  func @ 0x{start}:", file=sys.stderr)
        for ins in sample:
            print(f"    {ins}", file=sys.stderr)
    sys.exit(1)

print(f"{binary}: {c_funcs_total} GCC C functions checked, all baseline x86-64")
PY

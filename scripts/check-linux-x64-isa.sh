#!/usr/bin/env bash
# Check that `cc`-compiled C objects for Linux x86_64 stay on baseline x86-64.
# Runtime CPUID-dispatched objects from `ring` (`*-elf.o`, `*_adx*.o`) are skipped.
#
#   ./scripts/check-linux-x64-isa.sh <cargo-target-dir>
#   ./scripts/check-linux-x64-isa.sh --self-test
set -euo pipefail

if [[ "${1:-}" == "--self-test" ]]; then
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  cat > "$tmp/fixture.c" <<'EOF'
#include <stddef.h>
void xor64(unsigned char * __restrict dst, const unsigned char * __restrict src) {
  for (size_t i = 0; i < 64; i++) dst[i] ^= src[i];
}
int pop(unsigned long long x) { return __builtin_popcountll(x); }
EOF
  mkdir -p "$tmp/good/release" "$tmp/bad/release"
  gcc -O3 -march=x86-64 -mtune=generic -c "$tmp/fixture.c" -o "$tmp/good.o"
  ar rcs "$tmp/good/release/libgood.a" "$tmp/good.o"
  gcc -O3 -march=x86-64-v3 -c "$tmp/fixture.c" -o "$tmp/bad.o"
  ar rcs "$tmp/bad/release/libbad.a" "$tmp/bad.o"

  "$0" "$tmp/good"
  if "$0" "$tmp/bad" 2>/dev/null; then
    echo "::error::self-test failed: gate did not reject x86-64-v3 fixture" >&2
    exit 1
  fi
  echo "self-test passed: accepted baseline x86-64 and rejected x86-64-v3"
  exit 0
fi

target_dir="${1:?usage: check-linux-x64-isa.sh <cargo-target-dir> | --self-test}"

if [[ ! -d "$target_dir" ]]; then
  echo "::error::target directory not found: $target_dir" >&2
  exit 1
fi

python3 - "$target_dir" <<'PY'
import glob
import os
import re
import subprocess
import sys

target_dir = sys.argv[1]
all_archives = sorted(glob.glob(os.path.join(target_dir, "**", "*.a"), recursive=True))
release_archives = [p for p in all_archives if f"{os.sep}release{os.sep}" in p]
archives = release_archives if release_archives else all_archives

if not archives:
    entries = sorted(os.listdir(target_dir))
    print(
        f"::error::no static libraries found under {target_dir} (top-level entries: {entries})",
        file=sys.stderr,
    )
    sys.exit(1)

# Non-baseline x86-64 instructions introduced by x86-64-v2 / x86-64-v3
# (SSE3, SSSE3, SSE4.1/4.2, POPCNT, CMPXCHG16B, BMI1/2, ADX, AVX/AVX2/FMA).
# `tzcnt` (F3 0F BC) is omitted because GCC emits it under `-march=x86-64` for
# non-zero operands: pre-BMI1 CPUs ignore the F3 prefix and execute `bsf`.
non_baseline_re = re.compile(
    r"\b("
    r"v[a-z0-9]+|"
    r"shlx|shrx|sarx|rorx|bzhi|andn|blsi|blsmsk|blsr|mulx|pdep|pext|bextr|lzcnt|"
    r"adcx|adox|popcnt|movbe|crc32|cmpxchg16b|"
    r"haddp[sd]|hsubp[sd]|addsubp[sd]|movddup|movshdup|movsldup|lddqu|"
    r"pshufb|palignr|pabs[bwd]|phadd[wd]|phaddsw|phsub[wd]|phsubsw|pmaddubsw|pmulhrsw|psign[bwd]|"
    r"pblendw|pblendvb|blendp[sd]|blendvp[sd]|dpp[sd]|extractps|insertps|movntdqa|mpsadbw|"
    r"packusdw|pcmpeqq|pcmpgtq|pextr[bdq]|pinsr[bdq]|p(?:max|min)(?:s[bd]|u[wd])|"
    r"pmov[sz]x[bw][dwq]|pmov[sz]xdq|pmuldq|pmulld|ptest|round[ps][sd]|pcmp[ei]str[im]"
    r")\b"
)

c_objects_checked = 0
perlasm_skipped = 0
offending = []

for archive in archives:
    proc = subprocess.Popen(
        ["objdump", "-d", "--no-show-raw-insn", archive],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    current_obj = None
    skip_obj = False
    current_func = "<unknown>"
    obj_hits = []

    def flush_obj():
        if obj_hits:
            offending.append((os.path.basename(archive), current_obj, obj_hits[:5]))

    assert proc.stdout is not None
    for line in proc.stdout:
        m_obj = re.match(r"^(?:\S+\()?(\S+\.o)\)?:\s+file format\s+", line)
        if m_obj:
            flush_obj()
            current_obj = m_obj.group(1)
            obj_hits = []
            # ring's CPUID-dispatched assembly (`*-elf.o`) and ADX/BMI2
            # (`*_adx*.o`) objects are guarded at runtime.
            if current_obj.endswith("-elf.o") or "_adx" in current_obj:
                skip_obj = True
                perlasm_skipped += 1
            else:
                skip_obj = False
                c_objects_checked += 1
            continue
        if skip_obj or current_obj is None:
            continue
        m_fn = re.match(r"^[0-9a-f]+\s+<([^>]+)>:", line)
        if m_fn:
            current_func = m_fn.group(1)
            continue
        m_ins = re.match(
            r"^\s*([0-9a-f]+):\s+(?:(?:lock|rep|repz|repnz|data16|rex\S*)\s+)*([a-z0-9]+)(.*)",
            line,
        )
        if m_ins and non_baseline_re.search(m_ins.group(2)):
            obj_hits.append(f"{current_func} @ {m_ins.group(1)}: {m_ins.group(2)}{m_ins.group(3)}")

    flush_obj()
    stderr = proc.stderr.read() if proc.stderr else ""
    rc = proc.wait()
    if rc != 0:
        print(f"::error::objdump failed on {archive}: {stderr.strip()}", file=sys.stderr)
        sys.exit(1)

if c_objects_checked == 0:
    print(
        f"::error::no C object files found in {len(archives)} archive(s) under {target_dir}",
        file=sys.stderr,
    )
    sys.exit(1)

if offending:
    print(
        f"::error::{len(offending)}/{c_objects_checked} C object(s) under {target_dir} "
        f"contain non-baseline x86-64 instructions",
        file=sys.stderr,
    )
    for archive_name, obj_name, hits in offending[:10]:
        print(f"  {archive_name}({obj_name}):", file=sys.stderr)
        for h in hits:
            print(f"    {h}", file=sys.stderr)
    sys.exit(1)

print(
    f"{target_dir}: {c_objects_checked} C object(s) across {len(archives)} archive(s) checked "
    f"({perlasm_skipped} CPUID-dispatched perlasm object(s) skipped), all baseline x86-64"
)
PY

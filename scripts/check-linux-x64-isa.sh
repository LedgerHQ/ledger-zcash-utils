#!/usr/bin/env bash
# Check that every C object compiled by `cc` for Linux x86_64 (ring,
# secp256k1-sys, ...) stays on the baseline x86-64 ISA and does not emit
# unguarded AVX/AVX2/BMI2/ADX instructions (which Ubuntu 26.04's amd64v3 GCC
# default otherwise generates, causing SIGILL / exit 132 on pre-Haswell or
# non-AVX2 CPUs).
#
# Hand-written CPUID-dispatched perlasm objects (`*-elf.o` from `ring`) are
# skipped because their instructions are guarded at runtime by `cpuid`/`xgetbv`.
#
#   ./scripts/check-linux-x64-isa.sh <cargo-target-dir>
set -euo pipefail

target_dir="${1:?usage: check-linux-x64-isa.sh <cargo-target-dir>}"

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
if release_archives:
    all_archives = release_archives

if not all_archives:
    entries = sorted(os.listdir(target_dir))
    print(
        f"::error::no static libraries found under {target_dir} (top-level entries: {entries})",
        file=sys.stderr,
    )
    sys.exit(1)

# Keep only the newest archive per crate build directory prefix so stale
# cached build outputs from earlier flags do not trigger false positives.
newest_by_crate = {}
for path in all_archives:
    parts = path.split(os.sep)
    crate_dir = parts[-3] if len(parts) >= 3 and parts[-2] == "out" else os.path.basename(os.path.dirname(path))
    crate_prefix = re.sub(r"-[0-9a-f]{16}$", "", crate_dir)
    key = (crate_prefix, os.path.basename(path))
    if key not in newest_by_crate or os.path.getmtime(path) > os.path.getmtime(newest_by_crate[key]):
        newest_by_crate[key] = path
archives = sorted(newest_by_crate.values())

# Non-baseline x86-64 instructions introduced by -march=x86-64-v2 / x86-64-v3.
# `tzcnt` (F3 0F BC) is omitted because GCC emits it under `-march=x86-64` for
# non-zero operands: pre-BMI1 CPUs ignore the F3 prefix and execute `bsf`.
non_baseline_re = re.compile(
    r"\b("
    r"v[a-z0-9]+|"
    r"shlx|shrx|sarx|rorx|bzhi|andn|blsi|blsmsk|blsr|mulx|lzcnt|"
    r"adcx|adox|popcnt|movbe|crc32|pshufb|palignr|pmulld|ptest"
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
        m_ins = re.match(r"^\s*([0-9a-f]+):\s+([a-z0-9]+)(.*)", line)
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

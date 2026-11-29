#!/usr/bin/env python3
"""Cross-compile each implementation for a target core and list, per function,
the instructions that core's leakage model forbids. Writes isa_<core>.csv."""
import sys, os, re, csv, subprocess, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from targets import T
# Leakage models. Sources: Cortex-M3 TRM (UMULL/SMULL/UMLAL/SMLAL early termination, UDIV/SDIV 2-12 cycles);
# Cortex-M4 TRM (single-cycle 32x32->64 MAC, UDIV/SDIV 2-12 cycles); KyberSlash, TCHES 2025 (key recovery on
# Cortex-A7 via division timing); RISC-V Zkt (DIV/DIVU/REM/REMU not on the data-independent-latency list;
# MUL/MULH* on it, so they are safe only on cores that claim Zkt).
ARM = ("arm-none-eabi-gcc", "arm-none-eabi-objdump"); RV = ("riscv64-unknown-elf-gcc", "riscv64-unknown-elf-objdump")
CORES = {"cortex-m3": (ARM, ["-mcpu=cortex-m3", "-mthumb"]),
         "cortex-m4": (ARM, ["-mcpu=cortex-m4", "-mthumb"]),
         "cortex-a7": (ARM, ["-mcpu=cortex-a7", "-marm", "-mfloat-abi=soft"]),
         "rv32imc-zkt": (RV, ["--specs=picolibc.specs", "-march=rv32imc", "-mabi=ilp32"]),
         "rv32imc-nozkt": (RV, ["--specs=picolibc.specs", "-march=rv32imc", "-mabi=ilp32"])}
FORBID = {"cortex-m3": {"umull","smull","umlal","smlal","udiv","sdiv"}, "cortex-m4": {"udiv","sdiv"}, "cortex-a7": {"udiv","sdiv"},
          "rv32imc-zkt": {"div","divu","rem","remu"},
          "rv32imc-nozkt": {"div","divu","rem","remu","mul","mulh","mulhu","mulhsu"}}
core = sys.argv[1] if len(sys.argv) > 1 else "cortex-m3"
rows = []
for name, t in T.items():
    for opt in ["-O0", "-O2", "-O3", "-Os"]:
        cnt = collections.Counter()
        for src in t["src"]:
            if "randombytes" in src or "notrandombytes" in src: continue
            o = "/tmp/isa.o"
            (cc, od), cflags = CORES[core]
            r = subprocess.run([cc] + cflags + [opt, "-w", "-c", src, "-o", o] + [f"-I{i}" for i in t["inc"]] + [f"-D{x}" for x in t["defs"] if "CT_TESTING" not in x], capture_output=True, text=True)
            if r.returncode: print("compile fail", name, src, r.stderr[-300:]); continue
            d = subprocess.run([od, "-d", "--no-show-raw-insn", o], capture_output=True, text=True).stdout
            fn = None
            for line in d.splitlines():
                m = re.match(r"^[0-9a-f]+ <([^>]+)>:", line)
                if m: fn = m.group(1); continue
                m = re.match(r"^\s+[0-9a-f]+:\s+([a-z]+)(?:\.[a-z]+)?(?:\s|$)", line)
                if m and fn and m.group(1) in FORBID[core]:
                    cnt[(fn, m.group(1))] += 1
        for (fn, ins), n in sorted(cnt.items()):
            rows.append(dict(target=name, core=core, opt=opt, function=fn, insn=ins, count=n))
with open(f"isa_{core}.csv", "w", newline="") as fh:
    w = csv.DictWriter(fh, fieldnames=["target","core","opt","function","insn","count"]); w.writeheader(); w.writerows(rows)
print(core, len(rows), "rows")

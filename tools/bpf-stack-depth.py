#!/usr/bin/env python3
"""Approximates the BPF verifier's combined stack depth per entry point.

Parses `llvm-objdump -d -r`; frames are rounded up to 32 bytes as the
verifier does, and the deepest call chain per program is reported.

Usage: tools/bpf-stack-depth.py [OBJECT]
Without OBJECT, measures the object embedded in the last release build
(target/release/build/xlat464-*/out/xlat464), which is what the daemon loads.
"""
import glob, os, re, subprocess, sys

if len(sys.argv) > 1:
    obj = sys.argv[1]
else:
    # Cargo's layout of build-script output differs between versions, and
    # the newer one keeps the daemon's binary under a matching path: take
    # only BPF objects (ELF e_machine 247).
    def is_bpf(path):
        with open(path, "rb") as f:
            header = f.read(20)
        return header[:4] == b"\x7fELF" and int.from_bytes(header[18:20], "little") == 247
    candidates = [path for path in glob.glob("target/release/build/xlat464-*/out/xlat464")
                  + glob.glob("target/release/build/xlat464/*/out/xlat464") if is_bpf(path)]
    if not candidates:
        sys.exit("no eBPF object found; run `cargo build --release` first")
    obj = max(candidates, key=os.path.getmtime)
    print(f"{obj}")
lines = subprocess.run(["llvm-objdump", "-d", "-r", obj],
                       capture_output=True, text=True, check=True).stdout.splitlines()
funcs, by_addr = {}, {}
cur = section = None
calls = []  # (func, section, insn_addr, imm, reloc_symbol or None)
for i, line in enumerate(lines):
    m = re.match(r"^Disassembly of section (\S+):", line)
    if m:
        section = m.group(1); continue
    m = re.match(r"^([0-9a-f]+) <(.+)>:", line)
    if m:
        cur = m.group(2)
        funcs[cur] = {"depth": 0, "calls": set(), "section": section}
        by_addr[(section, int(m.group(1), 16))] = cur
        continue
    if cur is None:
        continue
    for off in re.findall(r"r10 - 0x([0-9a-f]+)", line):
        funcs[cur]["depth"] = max(funcs[cur]["depth"], int(off, 16))
    # "<index>: 85 10 .. <imm32 le>  call <imm>"; src_reg 1 marks a BPF-to-BPF call.
    m = re.match(r"\s*(\d+):\s+85 (\w)\w(?: \w\w){6}\s+call (\S+)", line)
    if m and m.group(2) == "1":
        reloc = None
        if i + 1 < len(lines):
            r = re.search(r"R_BPF_64_32\s+(\S+)", lines[i + 1])
            if r: reloc = r.group(1)
        calls.append((cur, section, int(m.group(1)) * 8, int(m.group(3), 0), reloc))

for func, sec, addr, imm, reloc in calls:
    if reloc is None:                      # PC-relative call inside the section
        target = by_addr.get((sec, addr + 8 + imm * 8))
    elif reloc.startswith("."):            # relative to a section symbol
        target = by_addr.get((reloc, (imm + 1) * 8))
    else:
        target = reloc
    funcs[func]["calls"].add(target or f"?{reloc}@{imm}")

def short(name):
    parts = re.findall(r"\d+([a-z_][a-z_0-9]*)", name)
    return "::".join(parts[-2:]) if parts else name

def deepest(f, seen=()):
    if f not in funcs or f in seen:
        return 0, []
    frame = (funcs[f]["depth"] + 31) // 32 * 32
    best, path = 0, []
    for c in funcs[f]["calls"]:
        d, p = deepest(c, seen + (f,))
        if d > best:
            best, path = d, p
    return frame + best, [f"{short(f)}({frame})"] + path

exceeded = False
programs = 0
for f, info in funcs.items():
    if info["section"] == "classifier":
        d, p = deepest(f)
        print(f"{f}: {d} bytes (limit 512)\n    {' -> '.join(p)}")
        exceeded = exceeded or d > 512
        programs += 1
if programs == 0:
    # Never pass because nothing was measured.
    sys.exit(f"no eBPF program found in {obj}")
sys.exit(1 if exceeded else 0)

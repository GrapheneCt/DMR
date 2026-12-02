#!/usr/bin/env python3
"""Offline firmware-compatibility verifier for DMR across decrypted SceAppMgr ELFs.

For every >= 3.55 decrypted SceAppMgr ELF provided (or found under a directory
tree of decrypted firmwares), verifies:
1. Its module_nid is present in DMR's profile table (DMR/profile.h).
2. Its import table actually imports the profile's (procmgr_lib_nid, grow_budget_nid)
   and (0x9AD8E213, 0x0139FC20) pairs.
3. Its segment-0 bytes match the exact pre-patch signatures at both
   sceAppMgrGrowMemory and sceAppMgrGrowMemory3.

Usage:
  check_firmware_compat.py <DIR_OR_ELF> [DIR_OR_ELF ...]
  VITA_DECRYPTED_ROOT=/path/to/decrypted check_firmware_compat.py
"""
import os
import re
import struct
import sys

AC_LIB_NID = 0x9AD8E213
AC_FUNC_NID = 0x0139FC20

LAYOUTS = {
    0: [
        ("GrowMemory", 0x0F76E, bytes.fromhex("D0 F8 38 31 04 46 BB B1"), 0x0F774, bytes.fromhex("17 E0")),
        ("GrowMemory3", 0x0F8C0, bytes.fromhex("D0 F8 38 31 04 46 BB B1"), 0x0F8C6, bytes.fromhex("17 E0")),
    ],
    1: [
        ("GrowMemory", 0x0F77A, bytes.fromhex("D0 F8 38 31 04 46 BB B1"), 0x0F780, bytes.fromhex("17 E0")),
        ("GrowMemory3", 0x0F8CC, bytes.fromhex("D0 F8 38 31 04 46 BB B1"), 0x0F8D2, bytes.fromhex("17 E0")),
    ],
    2: [
        ("GrowMemory", 0x0F7A2, bytes.fromhex("D0 F8 38 31 04 46 BB B1"), 0x0F7A8, bytes.fromhex("17 E0")),
        ("GrowMemory3", 0x0F8F4, bytes.fromhex("D0 F8 38 31 04 46 BB B1"), 0x0F8FA, bytes.fromhex("17 E0")),
    ],
    3: [
        (
            "GrowMemory",
            0x1D3AC,
            bytes.fromhex("D0 F8 38 51 4F F0 FF 33 04 46 01 21 DB F8 00 00 CB F8 04 30 00 2D 7D D1"),
            0x1D3C2,
            bytes.fromhex("00 BF"),
        ),
        (
            "GrowMemory3",
            0x1D6AE,
            bytes.fromhex("D0 F8 38 51 4F F0 FF 33 04 46 01 21 DB F8 00 00 CB F8 04 30 00 2D 40 F0 83 80"),
            0x1D6C2,
            bytes.fromhex("00 BF 00 BF"),
        ),
    ],
}

PROFILES = {
    0x94CEFE4B: (0x7A69DE86, 0x029378AC, 0),
    0xDFBC288C: (0x7A69DE86, 0x029378AC, 0),
    0xDBB29DB7: (0x7A69DE86, 0x029378AC, 0),
    0xB5F8EA7C: (0x7A69DE86, 0x029378AC, 0),
    0x23B967C5: (0xEB1F8EF7, 0x48DD3348, 0),
    0x437991F2: (0xEB1F8EF7, 0x48DD3348, 0),
    0x1C9879D6: (0xEB1F8EF7, 0x48DD3348, 0),
    0x54E2E984: (0xEB1F8EF7, 0x48DD3348, 1),
    0xC3C538DE: (0xEB1F8EF7, 0x48DD3348, 1),
    0x321E4852: (0xEB1F8EF7, 0x48DD3348, 2),
    0x700DA0CD: (0xEB1F8EF7, 0x48DD3348, 2),
    0xF7846B4E: (0xEB1F8EF7, 0x48DD3348, 2),
    0xA8E80BA8: (0xEB1F8EF7, 0x48DD3348, 2),
    0xB299D195: (0xEB1F8EF7, 0x48DD3348, 2),
    0x30007BD3: (0xEB1F8EF7, 0x48DD3348, 2),
    0x51C8AC87: (0xEB1F8EF7, 0x48DD3348, 3),
}


def parse_elf(path):
    with open(path, "rb") as f:
        d = f.read()
    if d[:4] != b"\x7fELF":
        return None
    u16 = lambda o: struct.unpack_from("<H", d, o)[0]
    u32 = lambda o: struct.unpack_from("<I", d, o)[0]
    e_entry = u32(0x18)
    phoff = u32(0x1C)
    phnum = u16(0x2C)
    segs = [struct.unpack_from("<8I", d, phoff + n * 0x20) for n in range(phnum)]

    def v2o(v):
        for t, off, va, _, fs, _, _, _ in segs:
            if t == 1 and va <= v < va + fs:
                return off + (v - va)
        return None

    seg_idx = e_entry >> 30
    mi = segs[seg_idx][1] + (e_entry & 0x3FFFFFFF)
    base = segs[seg_idx][2]
    mod_nid = u32(mi + 0x34)
    imp_top = u32(mi + 0x2C)
    imp_end = u32(mi + 0x30)
    imports = set()
    p = base + imp_top
    end = base + imp_end
    while p < end:
        fo = v2o(p)
        if fo is None:
            break
        size = u16(fo)
        if size not in (0x24, 0x34):
            break
        nfunc = u16(fo + 6)
        if size == 0x34:
            lib_nid, fnt = u32(fo + 0x10), u32(fo + 0x1C)
        else:
            lib_nid, fnt = u32(fo + 0x0C), u32(fo + 0x14)
        fnto = v2o(fnt)
        if fnto is not None:
            for i in range(nfunc):
                imports.add((lib_nid, u32(fnto + 4 * i)))
        p += size

    seg0 = [s for s in segs if s[0] == 1 and (s[6] & 1)][0]
    seg0_bytes = d[seg0[1] : seg0[1] + seg0[4]]
    return mod_nid, imports, seg0_bytes


def is_ge_355(rel_path):
    if "4.00_ina" in rel_path:
        return True
    m = re.search(r"(?:^|/)(\d+)\.(\d+)", rel_path)
    if not m:
        return False
    major, minor = int(m.group(1)), int(m.group(2))
    if minor >= 100:
        minor = minor // 10
    return (major, minor) >= (3, 55)


def collect_targets(args):
    targets = []
    for arg in args:
        if os.path.isdir(arg):
            root = os.path.abspath(arg)
            for dp, _, fns in os.walk(root):
                if "fs_dec" not in dp:
                    continue
                for fn in fns:
                    if fn in ("appmgr.skprx.elf", "appmgr.skprx", "appmgr.elf"):
                        full = os.path.join(dp, fn)
                        rel = os.path.relpath(full, root)
                        if is_ge_355(rel):
                            targets.append((full, rel))
        else:
            targets.append((arg, arg))
    return sorted(set(targets))


def check_one(path):
    parsed = parse_elf(path)
    if not parsed:
        return ("SKIP", path, None, ["not-an-ELF"])
    mod_nid, imports, seg0 = parsed
    if mod_nid not in PROFILES:
        return ("MISMATCH", path, mod_nid, [f"unknown-nid:0x{mod_nid:08X}"])
    procmgr_lib, grow_fn, layout_idx = PROFILES[mod_nid]
    fails = []
    if (procmgr_lib, grow_fn) not in imports:
        fails.append(f"missing-import:0x{procmgr_lib:08X}:0x{grow_fn:08X}")
    if (AC_LIB_NID, AC_FUNC_NID) not in imports:
        fails.append(f"missing-import:0x{AC_LIB_NID:08X}:0x{AC_FUNC_NID:08X}")
    for name, check_off, expected, patch_off, patch_bytes in LAYOUTS[layout_idx]:
        got = seg0[check_off : check_off + len(expected)]
        if got != expected:
            fails.append(f"sig:{name}@0x{check_off:X}")
        if not (check_off <= patch_off and patch_off + len(patch_bytes) <= check_off + len(expected)):
            fails.append(f"span:{name}")
    return ("OK" if not fails else "MISMATCH", path, mod_nid, fails)


def main(argv):
    args = argv[1:]
    if not args:
        env_root = os.environ.get("VITA_DECRYPTED_ROOT")
        if env_root:
            args = [env_root]
        else:
            print(
                "Usage: check_firmware_compat.py <DIR_OR_ELF> [DIR_OR_ELF ...]\n"
                "   or: VITA_DECRYPTED_ROOT=/path/to/decrypted check_firmware_compat.py",
                file=sys.stderr,
            )
            return 2
    targets = collect_targets(args)
    ok = mm = skip = 0
    seen_nids = set()
    for full, label in targets:
        st, _, nid, fails = check_one(full)
        if st == "OK":
            ok += 1
            seen_nids.add(nid)
            print(f"OK        {label}  nid=0x{nid:08X}")
        elif st == "MISMATCH":
            mm += 1
            tag = f" nid=0x{nid:08X}" if nid is not None else ""
            print(f"MISMATCH  {label}{tag}  [{','.join(fails)}]")
        else:
            skip += 1
            print(f"SKIP      {label}")
    print(f"\n{ok} OK, {mm} MISMATCH, {skip} SKIP, {len(targets)} total")
    print(f"{len(seen_nids)}/{len(PROFILES)} distinct profiles verified")
    return 1 if mm or ok == 0 else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

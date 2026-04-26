#!/usr/bin/env python3
"""
Factorio Achievement Unlocker (Windows PE) — UNTESTED

Same goals as the Linux script: re-enable Steam achievements regardless
of cheat mode, /c console commands, map editor usage, or low playtime
ratio, plus hide the cosmetic "play more than 50%" banner.

============================================================================
  WARNING: this script is UNTESTED on a real factorio.exe.
============================================================================

The Linux build is straightforward because Wube ships it unstripped, so
every patch site can be located by mangled symbol name. The Windows
build does not ship a PDB and its COFF symbol table is stripped, so
every site must be located by byte signature. The signatures below were
derived from the Linux build's instructions and adjusted with educated
guesses for Win64 calling conventions and MSVC code generation:

  * The 3-byte stub `B0 01 C3` (mov al,1; ret) is identical x86_64 — fine.
  * Map-flag setters: same `mov BYTE PTR [reg+disp32], 0x01` shape, but
    on Win64 `this` is in RCX (not RDI), and MSVC may pick a different
    base register entirely. We scan with a wildcard in the ModR/M byte.
  * The 50% playtime cmp+jae uses RCX/RAX on Linux. On Windows MSVC may
    pick different registers, so we search with a wildcard prefix.

Patch 1 (AchievementStats::allowed -> true) is the engine-level gate.
Without symbols, finding it blind is unreliable, so this script REQUIRES
you to pass `--allowed-rva 0xXXXXXXXX` derived from a one-time analysis
in Ghidra/IDA. Run `--find-help` for instructions.

Patches 2-5 are attempted blind. They may or may not match.

If something doesn't work, the script will tell you exactly which
signature failed and what was expected.

Usage
-----
    # First, find AchievementStats::allowed in Ghidra (see --find-help):
    py achievement_unlocker.py --find-help

    # Then patch:
    py achievement_unlocker.py --allowed-rva 0x1234567   # patch (with backup)
    py achievement_unlocker.py --status                  # check current state
    py achievement_unlocker.py --restore                 # undo from backup
    py achievement_unlocker.py --binary "D:\\Steam\\...\\factorio.exe" --allowed-rva 0x1234567
"""

import argparse
import os
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _pe import PE64


# ============================================================================
#  CONFIGURE THIS IF YOUR FACTORIO IS INSTALLED SOMEWHERE ELSE
# ============================================================================
FACTORIO_BINARY = Path(os.path.expandvars(
    r"%ProgramFiles(x86)%\Steam\steamapps\common\Factorio\bin\x64\factorio.exe"))


# --- Patch 1: AchievementStats::allowed -> return true ---------------------
PATCH_RETURN_TRUE = bytes.fromhex("B001C3")  # mov al, 1; ret
# Plausible function prologues so we don't smash a random instruction:
EXPECTED_PROLOGUES = {
    bytes.fromhex("48895C"): "mov [rsp+?], rbx (MSVC stash-and-frame)",
    bytes.fromhex("4889"):   "mov reg64, reg64 (MSVC frame setup)",
    bytes.fromhex("4053"):   "push rbx + REX",
    bytes.fromhex("4055"):   "push rbp + REX",
    bytes.fromhex("4154"):   "push r12",
    bytes.fromhex("4155"):   "push r13",
    bytes.fromhex("4156"):   "push r14",
    bytes.fromhex("4157"):   "push r15",
    bytes.fromhex("5548"):   "push rbp; rex...",
    bytes.fromhex("5340"):   "push rbx; rex...",
    bytes.fromhex("5641"):   "push rsi; rex...",
}


# --- Patches 2-4: Map flag setters via byte-signature scan in .text --------
# Pattern: `mov BYTE PTR [reg+disp32], 0x01` where disp32 ∈ {0x22f, 0x230}.
# Encoding: `C6 /0 disp32 imm8`. The ModR/M byte's r/m field encodes the
# base register (low 3 bits). We don't know which register MSVC picks per
# site, so we scan all 8 possible ModR/M values for r/m=0..7 with mod=10
# (32-bit displacement). Mod=10b, reg=000 (subopcode for /0 = mov r/m, imm),
# r/m=000..111 -> ModR/M = 0x80, 0x81, 0x82, 0x83, 0x84 (SIB), 0x85,
# 0x86, 0x87.
#
# Skipping ModR/M=0x84 because that requires a SIB byte (different length
# encoding); the Linux build doesn't use it for these setters and it'd
# need a separate scan.
SETTER_OFFSETS = [
    (0x22f, "[Map+0x22f]=1 (cheat-mode / command-ran flag)"),
    (0x230, "[Map+0x230]=1 (editor-used flag)"),
]
SETTER_RM_BYTES = [0x80, 0x81, 0x82, 0x83, 0x85, 0x86, 0x87]


def _setter_sig(modrm: int, offset: int, value: int) -> bytes:
    return bytes([0xC6, modrm]) + offset.to_bytes(4, "little") + bytes([value])


# --- Patch 5: AchievementGui::refresh banner -------------------------------
# Linux pattern: 48 3B 88 E0 02 00 00 73 0F  (cmp rcx,[rax+0x2e0]; jae +0x0f)
# We allow the two register-encoding bytes (the `88` ModR/M and the surrounding
# REX) to vary, by scanning for the cmp+disp pattern with a wildcard ModR/M
# and accepting any short forward jae after it.
REFRESH_DISP = (0x2e0).to_bytes(4, "little")  # struct offset for total_ticks/2
REFRESH_AFTER_JAE = bytes.fromhex("9090")  # nop; nop


def _read_n(binary: Path, offset: int, n: int) -> bytes:
    with binary.open("rb") as f:
        f.seek(offset)
        return f.read(n)


def _find_setter_sites(pe: PE64):
    """Return list of (file_offset, current_byte_value, label_offset)
    for every plausible Map-flag setter site found in .text."""
    hits = []
    for offset, label in SETTER_OFFSETS:
        for modrm in SETTER_RM_BYTES:
            sig01 = _setter_sig(modrm, offset, 0x01)
            sig00 = _setter_sig(modrm, offset, 0x00)
            for off in pe.find_all(sig01):
                hits.append((off, 0x01, offset, modrm, label))
            for off in pe.find_all(sig00):
                hits.append((off, 0x00, offset, modrm, label))
    return hits


def _find_refresh_sites(pe: PE64):
    """Find any `48 3B ?? E0 02 00 00 73 ??` in .text — the cmp/jae for
    the playtime banner. Returns list of (file_offset, current_jae_byte)."""
    s = pe.section(".text")
    if s is None:
        raise RuntimeError(".text section missing")
    region = pe.data[s["raw_offset"]:s["raw_offset"] + s["raw_size"]]
    out = []
    i = 0
    target_disp = REFRESH_DISP
    while True:
        # Look for the 7-byte cmp prefix `48 3B ?? E0 02 00 00`
        j = region.find(bytes.fromhex("483B"), i)
        if j < 0:
            break
        i = j + 1
        # 1 wildcard ModR/M, then disp32 must equal 0x2e0
        if j + 9 >= len(region):
            continue
        if region[j + 3:j + 7] != target_disp:
            continue
        jae = region[j + 7]
        nxt = region[j + 8]
        # Want jae short (0x73) or already-patched (0x90 0x90)
        if jae == 0x73 and nxt < 0x80:
            out.append((s["raw_offset"] + j + 7, 0x73, nxt))  # unpatched
        elif jae == 0x90 and nxt == 0x90:
            out.append((s["raw_offset"] + j + 7, 0x90, 0x90))  # patched
        elif jae == 0xEB and nxt < 0x80:
            out.append((s["raw_offset"] + j + 7, 0xEB, nxt))  # buggy jmp
    return out


def find_help():
    print("""Finding AchievementStats::allowed in Ghidra (~10 minutes)
=========================================================

The Windows build of factorio.exe doesn't ship symbols, so the engine
gate that this patcher overwrites must be located manually one time.

  1. Open `factorio.exe` in Ghidra (or IDA) and let auto-analysis finish.
  2. Search Strings for "Cheat mode is now enabled" or any nearby
     achievement-related console message.
  3. Find xrefs back to CommandProcessor::cheat — it's the function
     containing `mov BYTE PTR [rcx+0x22f], 0x01` (or similar register).
  4. The `1` literal store is the cheat-mode flag setter. From there,
     find code that READS `[reg+0x22f]` or `[reg+0x230]` — that's
     AchievementStats::allowed (and only a couple other places).
  5. AchievementStats::allowed is small (<0x300 bytes) and ends with a
     pattern of compares followed by `mov al, ?; ret` that returns a
     bool. It has many xrefs (~40 callers).
  6. Note its function start address. Subtract the PE image base (run
     `--status` to see it printed) to get the RVA.
  7. Pass that RVA: `--allowed-rva 0xXXXXXXXX`.

If you'd rather not, the existing public Windows tool
oorzkws/FactorioAchievementEnabler also patches a similar gate; check
its README for current offsets.""")


def status(binary: Path, allowed_rva: int = None):
    pe = PE64(binary)
    print(f"Binary:     {binary}")
    print(f"ImageBase:  0x{pe.image_base:x}")
    print(f"⚠ Windows port is UNTESTED. See script header.\n")

    print(f"[1] AchievementStats::allowed")
    if allowed_rva is None:
        print(f"    State:    SKIPPED (pass --allowed-rva, see --find-help)")
    else:
        file_off = pe.rva_to_file_offset(allowed_rva)
        if file_off is None:
            print(f"    ERROR: RVA 0x{allowed_rva:x} not in any section.")
        else:
            cur3 = _read_n(binary, file_off, 3)
            print(f"    RVA:      0x{allowed_rva:x}")
            print(f"    File off: 0x{file_off:x}")
            print(f"    Bytes:    {cur3.hex(' ')}")
            if cur3 == PATCH_RETURN_TRUE:
                print(f"    State:    PATCHED  (always returns true)")
            else:
                desc = next((d for p, d in EXPECTED_PROLOGUES.items()
                            if cur3.startswith(p)), None)
                if desc:
                    print(f"    State:    UNPATCHED  ({desc})")
                else:
                    print(f"    State:    UNKNOWN  (prologue not recognized; "
                          f"refusing to patch — verify the RVA in Ghidra)")

    print(f"\n[2-4] Map-flag setters in .text (cheat / editor / command flags)")
    setter_hits = _find_setter_sites(pe)
    if not setter_hits:
        print(f"    No `mov BYTE PTR [reg+0x22f|0x230], 0/1` setters found.")
        print(f"    Either the Map struct layout differs on Windows, or")
        print(f"    MSVC inlined / hoisted the writes. Manual analysis needed.")
    else:
        for off, val, struct_off, modrm, label in setter_hits:
            state = "PATCHED" if val == 0 else "UNPATCHED"
            print(f"    0x{off:x}  modrm=0x{modrm:02x} disp=0x{struct_off:x}  "
                  f"value=0x{val:02x}  [{state}]  {label}")

    print(f"\n[5] AchievementGui::refresh '50% playtime' banner (cosmetic)")
    refresh_hits = _find_refresh_sites(pe)
    if not refresh_hits:
        print(f"    No `cmp ...,[reg+0x2e0]; jae +short` pattern found.")
    else:
        for off, b1, b2 in refresh_hits:
            if b1 == 0x73:
                state = "UNPATCHED  (jae +0x{:x})".format(b2)
            elif b1 == 0x90 and b2 == 0x90:
                state = "PATCHED  (NOPed)"
            elif b1 == 0xEB:
                state = "BUGGY  (jmp; banner forced visible — re-run to fix)"
            else:
                state = "UNKNOWN"
            print(f"    0x{off:x}  bytes={b1:02x} {b2:02x}  [{state}]")


def collect_actions(pe: PE64, binary: Path, allowed_rva: int):
    actions = []

    # Patch 1
    if allowed_rva is not None:
        file_off = pe.rva_to_file_offset(allowed_rva)
        if file_off is None:
            raise RuntimeError(
                f"--allowed-rva 0x{allowed_rva:x} maps to no section.")
        cur3 = _read_n(binary, file_off, 3)
        if cur3 == PATCH_RETURN_TRUE:
            print(f"[1] AchievementStats::allowed already patched.")
        elif not any(cur3.startswith(p) for p in EXPECTED_PROLOGUES):
            raise RuntimeError(
                f"[1] Refusing: bytes at 0x{file_off:x} are {cur3.hex(' ')}, "
                f"not a recognized function prologue. Is the RVA correct?")
        else:
            actions.append((file_off, cur3, PATCH_RETURN_TRUE,
                            "AchievementStats::allowed -> return true"))
    else:
        print(f"[1] SKIPPED — pass --allowed-rva to patch the engine gate.")
        print(f"    Without it, the other patches alone WILL NOT unlock "
              f"achievements. See --find-help.")

    # Patches 2-4
    setter_hits = _find_setter_sites(pe)
    setter_actions = 0
    for off, val, struct_off, modrm, label in setter_hits:
        if val == 0:
            continue
        sig01 = _setter_sig(modrm, struct_off, 0x01)
        sig00 = _setter_sig(modrm, struct_off, 0x00)
        actions.append((off, sig01, sig00, f"setter at 0x{off:x} ({label})"))
        setter_actions += 1
    if setter_actions == 0:
        if any(v == 0 for _, v, _, _, _ in setter_hits):
            print(f"[2-4] All setters already patched.")
        else:
            print(f"[2-4] No setter sites found — skipping (see --status).")

    # Patch 5
    refresh_hits = _find_refresh_sites(pe)
    for off, b1, b2 in refresh_hits:
        if b1 == 0x73:
            actions.append((off, bytes([b1, b2]), REFRESH_AFTER_JAE,
                            f"refresh banner jae->nop;nop at 0x{off:x}"))
        elif b1 == 0xEB:
            actions.append((off, bytes([b1, b2]), REFRESH_AFTER_JAE,
                            f"refresh banner BUGGY jmp->nop;nop at 0x{off:x}"))
    if not refresh_hits:
        print(f"[5] No refresh-banner site found — skipping.")

    return actions


def patch(binary: Path, allowed_rva: int, dry_run: bool):
    pe = PE64(binary)
    actions = collect_actions(pe, binary, allowed_rva)

    if not actions:
        print("Nothing to do — all patches already applied (or none found).")
        return

    backup = binary.with_suffix(binary.suffix + ".bak")
    print(f"\nPlanned patches:")
    for off, before, after, label in actions:
        print(f"  0x{off:x}: {before.hex(' ')} -> {after.hex(' ')}  [{label}]")
    print(f"\nBackup: {backup}")

    if dry_run:
        print("\n--dry-run: not writing changes.")
        return

    print("\n⚠ Windows port is UNTESTED. Backup will be created — keep it.\n")
    if not backup.exists():
        shutil.copy2(binary, backup)
        print(f"Backup created.")
    else:
        print(f"Backup already exists, leaving it alone.")

    with binary.open("r+b") as f:
        for off, _, after, _ in actions:
            f.seek(off)
            f.write(after)
    print(f"Applied {len(actions)} patch(es).")


def restore(binary: Path):
    backup = binary.with_suffix(binary.suffix + ".bak")
    if not backup.exists():
        print(f"No backup at {backup}; cannot restore.", file=sys.stderr)
        sys.exit(1)
    mode = binary.stat().st_mode
    shutil.copy2(backup, binary)
    os.chmod(binary, mode)
    print(f"Restored from {backup}.")


def main():
    p = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--binary", type=Path, default=FACTORIO_BINARY,
                   help="Path to factorio.exe (default: Steam-on-Windows path)")
    p.add_argument("--allowed-rva", type=lambda x: int(x, 0), default=None,
                   help="RVA of AchievementStats::allowed (see --find-help)")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--restore", action="store_true")
    p.add_argument("--status", action="store_true")
    p.add_argument("--find-help", action="store_true",
                   help="Print instructions for finding the allowed() RVA.")
    args = p.parse_args()

    if args.find_help:
        find_help()
        return

    if not args.binary.exists():
        print(f"Binary not found: {args.binary}", file=sys.stderr)
        print(f"Edit FACTORIO_BINARY in {Path(__file__).name} or pass --binary",
              file=sys.stderr)
        sys.exit(1)

    if args.status:
        status(args.binary, args.allowed_rva)
    elif args.restore:
        restore(args.binary)
    else:
        patch(args.binary, args.allowed_rva, args.dry_run)


if __name__ == "__main__":
    main()

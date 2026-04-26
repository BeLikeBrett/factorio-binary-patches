#!/usr/bin/env python3
"""
Factorio Achievement Unlocker (Linux ELF)

Re-enables Steam achievements regardless of:
  - cheat mode toggled
  - /c console commands run
  - map editor opened
  - low playtime ratio on the save (<50% of total runtime played)

Also hides the now-meaningless "play more than 50%" banner in the
achievements UI.

Five patches, three groups:

  1. AchievementStats::allowed() -> always returns true.
     Single gate consulted by ~40 grant paths (Shooter::shootInternal,
     EntityWithHealth::trackKillStats, ScenarioExecutionContext::setPlayerWon,
     all AchievementStats::on* events, Achievement::onGainedLocal/Global)
     and by AchievementPrototype::failed() which drives the per-card UI
     status. With this patch, every grant path passes — including the
     low-playtime check — and the UI stops greying out cards.

  2. CommandProcessor::{editor, cheat, doExecuteCommand} setter sites.
     Flip `mov BYTE PTR [Map+0x22f|0x230], 0x01` to `..., 0x00` so the
     in-memory Map flags are never set during a session. Belt-and-
     suspenders: any read path we may not have traced sees a clean Map,
     and saves written during the session don't carry the dirty bit.

  3. AchievementGui::refresh() — `jae` -> `nop; nop` over the branch
     that displays the "play more than 50% of total runtime" warning
     widget. Cosmetic; (1) already bypasses the gameplay gate, this
     just removes the now-meaningless nag.

Symbol-located, so it survives Factorio updates as long as Wube doesn't
strip the binary (they haven't, in years).

Usage
-----
    ./achievement_unlocker.py            # patch (with backup)
    ./achievement_unlocker.py --dry-run
    ./achievement_unlocker.py --restore
    ./achievement_unlocker.py --status
    ./achievement_unlocker.py --binary /path/to/factorio
"""

import argparse
import os
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _elf import Elf64


# ============================================================================
#  CONFIGURE THIS IF YOUR FACTORIO IS INSTALLED SOMEWHERE ELSE
# ============================================================================
#
#  Default below is the Steam-on-Linux path. If your install lives elsewhere,
#  edit FACTORIO_BINARY to point at the actual `factorio` executable.
#
#  Common alternative locations:
#    Steam (custom library):  /path/to/SteamLibrary/steamapps/common/Factorio/bin/x64/factorio
#    Standalone tarball:      ~/factorio/bin/x64/factorio
#    System package:          /usr/bin/factorio  or  /opt/factorio/bin/x64/factorio
#    Flatpak:                 ~/.var/app/com.valvesoftware.Steam/.local/share/Steam/steamapps/common/Factorio/bin/x64/factorio
#
#  You can also override on the command line: --binary /your/path/factorio
# ============================================================================
FACTORIO_BINARY = Path.home() / ".local/share/Steam/steamapps/common/Factorio/bin/x64/factorio"


# --- Patch 1: AchievementStats::allowed -> return true ---------------------
SYMBOL_ALLOWED = "_ZN16AchievementStats7allowedERK3Map9NamedBoolI21IsLocalAchievementTagEbb"
PATCH_RETURN_TRUE = bytes.fromhex("B001C3")  # mov al, 1; ret
EXPECTED_PROLOGUES = {
    bytes.fromhex("554889"): "push rbp; mov rbp,rsp (frame-pointer prologue)",
}

# --- Patches 2-4: flip Map-flag setters from `..,0x01` to `..,0x00` ---------
SETTER_PATCHES = [
    (
        "_ZN16CommandProcessor6editorERK13CommandSourceRKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE",
        bytes.fromhex("C68730020000" "01"),
        bytes.fromhex("C68730020000" "00"),
        "CommandProcessor::editor sets [Map+0x230]=1 (editor-used flag)",
    ),
    (
        "_ZN16CommandProcessor5cheatERK13CommandSourceRKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE",
        bytes.fromhex("C6872F020000" "01"),
        bytes.fromhex("C6872F020000" "00"),
        "CommandProcessor::cheat sets [Map+0x22f]=1 (cheat-mode flag)",
    ),
    (
        "_ZN16CommandProcessor16doExecuteCommandERK13CommandSourceRKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEEbb",
        bytes.fromhex("C6802F020000" "01"),
        bytes.fromhex("C6802F020000" "00"),
        "CommandProcessor::doExecuteCommand sets [Map+0x22f]=1 (command-ran flag)",
    ),
]

# --- Patch 5: AchievementGui::refresh — hide the '50% playtime' banner ------
SYMBOL_REFRESH = "_ZN14AchievementGui7refreshEv"
# 48 3b 88 e0 02 00 00  =  cmp rcx, QWORD PTR [rax+0x2e0]
# 73 0f                 =  jae +0x0f  (taken when player_ticks < total/2)
SIG_REFRESH_BEFORE = bytes.fromhex("483B88E0020000" "730F")
SIG_REFRESH_AFTER  = bytes.fromhex("483B88E0020000" "9090")
# Defensive: an earlier version of the standalone playtime script wrote
# `eb 0f` (jmp), which always shows the banner. Detect and re-fix it.
SIG_REFRESH_BUGGY  = bytes.fromhex("483B88E0020000" "EB0F")


def find_allowed_offset(elf: Elf64):
    sym = elf.find_symbol(SYMBOL_ALLOWED)
    if sym is None:
        raise RuntimeError(f"Symbol '{SYMBOL_ALLOWED}' not found.")
    va, size = sym
    file_off = elf.va_to_file_offset(va)
    if file_off is None:
        raise RuntimeError(f"Could not map VA 0x{va:x} to file offset.")
    return file_off, va, size


def find_refresh_site(elf: Elf64):
    """Returns (file_offset, state). state ∈ {UNPATCHED, PATCHED, BUGGY, UNKNOWN}."""
    for sig, label in [(SIG_REFRESH_BEFORE, "UNPATCHED"),
                       (SIG_REFRESH_AFTER, "PATCHED"),
                       (SIG_REFRESH_BUGGY, "BUGGY")]:
        site = elf.find_signature_in_symbol(SYMBOL_REFRESH, sig)
        if site is not None:
            return site, label
    return None, "UNKNOWN"


def read_n(binary: Path, offset: int, n: int) -> bytes:
    with binary.open("rb") as f:
        f.seek(offset)
        return f.read(n)


def status(binary: Path):
    elf = Elf64(binary)
    print(f"Binary: {binary}")

    file_off, va, size = find_allowed_offset(elf)
    cur3 = read_n(binary, file_off, 3)
    print(f"\n[1] AchievementStats::allowed")
    print(f"    VA:       0x{va:x}  (size 0x{size:x})")
    print(f"    File off: 0x{file_off:x}")
    print(f"    Bytes:    {cur3.hex(' ')}")
    if cur3 == PATCH_RETURN_TRUE:
        print(f"    State:    PATCHED  (always returns true)")
    elif cur3[:3] in EXPECTED_PROLOGUES:
        print(f"    State:    UNPATCHED  ({EXPECTED_PROLOGUES[cur3[:3]]})")
    else:
        print(f"    State:    UNKNOWN  (prologue not recognized)")

    for i, (sym_name, sig, repl, label) in enumerate(SETTER_PATCHES, start=2):
        print(f"\n[{i}] {label}")
        try:
            site = elf.find_signature_in_symbol(sym_name, sig)
            if site is None:
                already = elf.find_signature_in_symbol(sym_name, repl)
                state = "PATCHED" if already is not None else "UNKNOWN"
                site = already
            else:
                state = "UNPATCHED"
        except RuntimeError as e:
            print(f"    ERROR: {e}")
            continue
        if site is not None:
            print(f"    File off: 0x{site:x}")
            print(f"    Bytes:    {read_n(binary, site, len(sig)).hex(' ')}")
        print(f"    State:    {state}")

    print(f"\n[5] AchievementGui::refresh — '50% playtime' banner (cosmetic)")
    site, state = find_refresh_site(elf)
    if site is None:
        print(f"    State:    UNKNOWN  (signature not found)")
    else:
        cur = read_n(binary, site, len(SIG_REFRESH_BEFORE))
        descs = {
            "UNPATCHED": "banner shown when player_ticks < total/2",
            "PATCHED":   "banner hidden (NOPed jump)",
            "BUGGY":     "BAD: old script wrote jmp; banner is always shown. Re-run to fix.",
        }
        print(f"    File off: 0x{site:x}")
        print(f"    Bytes:    {cur.hex(' ')}")
        print(f"    State:    {state}  ({descs.get(state, '')})")


def collect_actions(elf: Elf64, binary: Path):
    actions = []

    file_off, va, size = find_allowed_offset(elf)
    cur3 = read_n(binary, file_off, 3)
    if cur3 == PATCH_RETURN_TRUE:
        print(f"[1] AchievementStats::allowed already patched.")
    elif cur3[:3] not in EXPECTED_PROLOGUES:
        raise RuntimeError(
            f"[1] Refusing: bytes at 0x{file_off:x} are {cur3.hex(' ')}, "
            f"not a known prologue.")
    else:
        actions.append((file_off, cur3, PATCH_RETURN_TRUE,
                        "AchievementStats::allowed -> return true"))

    for sym_name, sig, repl, label in SETTER_PATCHES:
        site = elf.find_signature_in_symbol(sym_name, sig)
        if site is None:
            already = elf.find_signature_in_symbol(sym_name, repl)
            if already is not None:
                print(f"[setter] {label} already patched.")
                continue
            raise RuntimeError(
                f"[setter] Signature not found in {sym_name} — "
                f"Factorio may have refactored it.")
        actions.append((site, sig, repl, label))

    site, state = find_refresh_site(elf)
    if site is None:
        raise RuntimeError(
            f"[5] Signature not found in {SYMBOL_REFRESH} — "
            f"Factorio may have refactored AchievementGui::refresh.")
    if state == "PATCHED":
        print("[5] AchievementGui::refresh banner already patched.")
    else:
        cur = read_n(binary, site, len(SIG_REFRESH_BEFORE))
        actions.append((site, cur, SIG_REFRESH_AFTER,
                        "AchievementGui::refresh banner -> hidden"))

    return actions


def patch(binary: Path, dry_run: bool):
    elf = Elf64(binary)
    actions = collect_actions(elf, binary)

    if not actions:
        print("Nothing to do — all patches already applied.")
        return

    backup = binary.with_suffix(binary.suffix + ".bak")
    print(f"\nPlanned patches:")
    for off, before, after, label in actions:
        print(f"  0x{off:x}: {before.hex(' ')} -> {after.hex(' ')}  [{label}]")
    print(f"\nBackup: {backup}")

    if dry_run:
        print("\n--dry-run: not writing changes.")
        return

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
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--binary", type=Path, default=FACTORIO_BINARY,
                   help=f"Path to factorio binary (default: {FACTORIO_BINARY})")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--restore", action="store_true")
    p.add_argument("--status", action="store_true")
    args = p.parse_args()

    if not args.binary.exists():
        print(f"Binary not found: {args.binary}", file=sys.stderr)
        print(f"Edit FACTORIO_BINARY in {Path(__file__).name} or pass --binary",
              file=sys.stderr)
        sys.exit(1)

    if args.status:
        status(args.binary)
    elif args.restore:
        restore(args.binary)
    else:
        patch(args.binary, args.dry_run)


if __name__ == "__main__":
    main()

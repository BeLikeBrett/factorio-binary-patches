#!/usr/bin/env python3
"""
Factorio Playtime Unlocker (Linux ELF)

Hides the "you need to play more than 50% of the game's total runtime"
banner in the Achievements panel and removes the cosmetic gate that
suggests a save is ineligible because of low playtime ratio.

The actual achievement gate is `AchievementStats::allowed`, which
achievement_unlocker.py forces to true — that already bypasses any
playtime check at the engine level. This script handles the cosmetic
display so the panel stops nagging.

What it patches
---------------
  AchievementGui::refresh() at the conditional that decides whether
  to display the warning widget:

      cmp  rcx, QWORD PTR [rax+0x2e0]   ; (total_ticks/2) vs player_ticks
      jae  show_warning                  ; taken when player played < half
      mov  rdi, r14                      ; <-- fall-through HIDES the widget
      xor  esi, esi                      ;     (calls setVisible(widget, 0))
      call Widget::setVisible

  We want to never take the jump, so the fall-through always runs.
  Two-byte patch: `jae +0x0f` (73 0f) -> `nop; nop` (90 90).

Apply alongside achievement_unlocker.py for a clean panel + working
unlocks.

Usage
-----
    ./playtime_unlocker.py            # patch (with backup)
    ./playtime_unlocker.py --dry-run
    ./playtime_unlocker.py --restore
    ./playtime_unlocker.py --status
    ./playtime_unlocker.py --binary /path/to/factorio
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


# AchievementGui::refresh()
SYMBOL_REFRESH = "_ZN14AchievementGui7refreshEv"

# The 9-byte cmp+jae instruction pair we want to find and patch.
# 48 3b 88 e0 02 00 00  =  cmp rcx, QWORD PTR [rax+0x2e0]
# 73 0f                 =  jae +0x0f  (taken when total/2 >= player_ticks,
#                                      i.e. player played < half -> show warning)
# Below the jae is the fall-through that calls Widget::setVisible(warning, 0)
# to hide the warning. We want to ALWAYS fall through, so we replace the
# jae with two NOPs.
SIG_BEFORE = bytes.fromhex("483B88E0020000" "730F")
SIG_AFTER  = bytes.fromhex("483B88E0020000" "9090")
# Defensive: if a buggy earlier version of this script wrote `eb 0f` (jmp),
# detect that too so --status reports it and we can re-patch it cleanly.
SIG_BUGGY  = bytes.fromhex("483B88E0020000" "EB0F")


def read_n(binary: Path, offset: int, n: int) -> bytes:
    with binary.open("rb") as f:
        f.seek(offset)
        return f.read(n)


def find_site(elf: Elf64):
    """Returns (file_offset, state). state ∈ {UNPATCHED, PATCHED, BUGGY, UNKNOWN}."""
    for sig, label in [(SIG_BEFORE, "UNPATCHED"),
                       (SIG_AFTER, "PATCHED"),
                       (SIG_BUGGY, "BUGGY")]:
        site = elf.find_signature_in_symbol(SYMBOL_REFRESH, sig)
        if site is not None:
            return site, label
    return None, "UNKNOWN"


def status(binary: Path):
    elf = Elf64(binary)
    print(f"Binary: {binary}")
    print(f"\n[1] AchievementGui::refresh — '50% playtime' warning")
    site, state = find_site(elf)
    if site is None:
        print(f"    State: UNKNOWN  (signature not found; Factorio may have refactored)")
        return
    cur = read_n(binary, site, len(SIG_BEFORE))
    print(f"    File off: 0x{site:x}")
    print(f"    Bytes:    {cur.hex(' ')}")
    descs = {
        "UNPATCHED": "warning shown when player_ticks < total/2",
        "PATCHED":   "warning always hidden (NOPed jump)",
        "BUGGY":     "BAD: earlier script version wrote jmp; warning is always shown. Re-run to fix.",
    }
    print(f"    State:    {state}  ({descs.get(state, '')})")


def patch(binary: Path, dry_run: bool):
    elf = Elf64(binary)
    site, state = find_site(elf)
    if site is None:
        raise RuntimeError(
            f"Signature not found in {SYMBOL_REFRESH}. "
            f"Factorio may have refactored AchievementGui::refresh.")
    if state == "PATCHED":
        print("Already patched. Nothing to do.")
        return

    cur = read_n(binary, site, len(SIG_BEFORE))
    backup = binary.with_suffix(binary.suffix + ".bak")
    print(f"Patch site: 0x{site:x}  (in {SYMBOL_REFRESH})")
    print(f"Before:     {cur.hex(' ')}  ({state})")
    print(f"After:      {SIG_AFTER.hex(' ')}  (jae -> nop; nop)")
    print(f"Backup:     {backup}")

    if dry_run:
        print("\n--dry-run: not writing changes.")
        return

    if not backup.exists():
        shutil.copy2(binary, backup)
        print("Backup created.")
    else:
        print("Backup already exists, leaving it alone.")

    with binary.open("r+b") as f:
        f.seek(site)
        f.write(SIG_AFTER)
    print("Patched.")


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

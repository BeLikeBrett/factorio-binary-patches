# Factorio Binary Patches

A small Python patcher that re-enables Steam achievements on the
single-player Factorio binary regardless of cheat mode, `/c` console
commands, map-editor usage, or low playtime ratio. No mods, no DLLs,
no online services — pure byte patches against the native binary,
with backup and restore.

| Platform | Status | Script |
| --- | --- | --- |
| Linux (ELF) | Tested on Factorio 2.0.76 / Space Age | [`linux/achievement_unlocker.py`](linux/achievement_unlocker.py) |
| Windows (PE) | **UNTESTED — best-effort scaffold** | [`windows/achievement_unlocker.py`](windows/achievement_unlocker.py) |

## What it does

A single script per platform applies five patches:

1. **`AchievementStats::allowed()` → always returns `true`.** This is
   the single gate consulted by ~40 grant paths
   (`Shooter::shootInternal`, `EntityWithHealth::trackKillStats`,
   `ScenarioExecutionContext::setPlayerWon`, every `AchievementStats::on*`
   event, `Achievement::onGainedLocal/Global`) and by
   `AchievementPrototype::failed()` which drives the per-card UI
   status. With this patch every grant path passes — including the
   <50% playtime check — and the panel stops greying out cards as
   "cheat used / editor used".

2. **`CommandProcessor::{editor, cheat, doExecuteCommand}` setter sites.**
   Flip `mov BYTE PTR [Map+0x22f|0x230], 0x01` to `..., 0x00` so the
   in-memory Map dirty flags are never set during a session. Belt-and-
   suspenders: any read path we may not have traced sees a clean Map,
   and saves written during the session don't carry the dirty bit.

3. **`AchievementGui::refresh()` banner.** Flip `jae` → `nop; nop`
   over the branch that displays the cosmetic "play more than 50% of
   total runtime" warning widget. The gameplay gate itself is already
   bypassed by (1); this just removes the now-meaningless nag.

Each script makes a `.bak` next to the binary the first time it runs.
`--restore` puts the original back.

## Usage — Linux

```bash
git clone https://github.com/BeLikeBrett/factorio-achievement-unlocker.git
cd factorio-achievement-unlocker
./linux/achievement_unlocker.py            # patch (with backup)
./linux/achievement_unlocker.py --status   # check current state
./linux/achievement_unlocker.py --dry-run  # preview without writing
./linux/achievement_unlocker.py --restore  # restore from .bak
./linux/achievement_unlocker.py --binary /path/to/factorio
```

Default install path is the Steam-on-Linux one
(`~/.local/share/Steam/steamapps/common/Factorio/bin/x64/factorio`).
Common alternatives (Flatpak, custom Steam library, system package,
standalone tarball) are listed at the top of the script.

The Linux build is unstripped — Wube ships full C++ symbols in
`.symtab`, so each patch site is located by mangled function name.
That means the script keeps working across Factorio updates as long
as Wube doesn't rename the targeted functions or change the relevant
struct layout.

## Usage — Windows (UNTESTED)

> The Windows version is a best-effort port. The Linux build is
> straightforward because Wube ships it unstripped. The Windows build
> ships no PDB and has its COFF symbol table stripped, so every patch
> site has to be located by byte signature. The signatures here were
> derived from the Linux build's instructions, with educated guesses
> for Win64 calling conventions and MSVC code generation. **They may
> or may not match a real `factorio.exe`.** If they don't, the script
> tells you what was expected.

```cmd
py windows\achievement_unlocker.py --find-help
py windows\achievement_unlocker.py --allowed-rva 0x1234567 --status
py windows\achievement_unlocker.py --allowed-rva 0x1234567 --dry-run
py windows\achievement_unlocker.py --allowed-rva 0x1234567
py windows\achievement_unlocker.py --restore
py windows\achievement_unlocker.py --binary "D:\Steam\...\factorio.exe" --allowed-rva ...
```

### Windows: which patches work without manual analysis?

| Patch | How it's located on Windows | Likely to work blind? |
| --- | --- | --- |
| 1. `allowed → true` | **Requires manual RVA from Ghidra/IDA** (script refuses to patch otherwise). Run `--find-help` for steps. | n/a — manual |
| 2-4. Map-flag setters | Byte-signature scan in `.text` for `mov BYTE PTR [reg+0x22f\|0x230], 0x01` with wildcard ModR/M. | Decent — depends on whether MSVC's `Map` layout puts the flags at the same offsets. |
| 5. Refresh banner | Byte-signature scan for `cmp ...,[reg+0x2e0]; jae +short` with wildcard. | Decent — depends on the `AchievementGui` struct having a similar layout. |

**Important:** without patch 1, the others alone do **not** unlock
achievements. The engine still consults `allowed()`, which is what
`achievement_unlocker.py`'s primary job is to overwrite. If you can't
or don't want to do the Ghidra step, the existing public Windows tool
[oorzkws/FactorioAchievementEnabler](https://github.com/oorzkws/FactorioAchievementEnabler)
patches a similar gate and may be easier to use as-is.

## Steam updates

Steam will overwrite the patched binary on every Factorio update.
Just re-run the script after; it detects the unpatched state and
re-applies. On Linux the symbol-located patches survive transparently
across updates. On Windows you'll likely have to re-derive the
`--allowed-rva` after each update.

## Compatibility

Linux: tested against Factorio **2.0.76 (build 84451, linux64, steam)**
with Space Age. Should work on any version where Wube ships an
unstripped Linux binary (every release for years).

Windows: untested. Patches 2-5 are best-effort byte signatures. If a
signature isn't found, the script prints what was expected so you can
adjust.

## Safety / scope

- Only modifies your local copy of the binary. Doesn't touch saves,
  settings, or Steam data.
- Each script makes a `.bak` next to the binary the first time it
  runs. `--restore` puts the original back.
- Achievements you earn after patching register normally with Steam.
  Once Steam has recorded an achievement, it's permanent on your
  account regardless of future game state.
- Multiplayer: the patches affect only your local executable. They
  have no effect on other players or on which servers you can join —
  Factorio doesn't checksum the binary.

## License

MIT.

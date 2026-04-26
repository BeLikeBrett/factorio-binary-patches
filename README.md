# Factorio Binary Patches (Linux)

Two small Python scripts that patch the native Linux Factorio binary so
Steam achievements work the way most single-player runs would expect.
No mods, no DLLs, no online services. Pure ELF byte patches, with backup
and restore.

## What's in here

| Script | What it does |
| --- | --- |
| `achievement_unlocker.py` | Re-enables achievements on saves that touched the map editor, used cheat mode, or ran a `/c` console command. |
| `playtime_unlocker.py` | Hides the "you need to play more than 50% of the game's total runtime" banner in the achievements panel. |

Both are safe to apply together. Each makes a `.bak` next to the binary and supports `--restore`, `--status`, and `--dry-run`.

## How they work (brief)

Static analysis of the unstripped Linux binary (`bin/x64/factorio`) — Wube ships it with full C++ symbols, which makes targeting specific functions trivial.

### `achievement_unlocker.py`

1. **`AchievementStats::allowed(...)`** is the single gate that ~40 different code paths consult before granting an achievement (`Achievement::onGainedLocal`, `onGainedGlobal`, every `AchievementStats::on*` event, `Shooter::shootInternal`, `EntityWithHealth::trackKillStats`, `ScenarioExecutionContext::setPlayerWon`, etc.). The first three bytes are overwritten with `mov al, 1; ret` (`B0 01 C3`) so the function unconditionally returns `true`.
2. The same patch also fixes the per-card UI display: `AchievementPrototype::failed()` calls `allowed()` first and only enters the cheat-disable failure path if it returns false. With our patch, the panel renders normal progress instead of "editor used / cheat mode" gray-outs.
3. **Three setter sites** in `CommandProcessor::editor`, `::cheat`, and `::doExecuteCommand` write `[Map+0x22f]=1` or `[Map+0x230]=1` when you toggle cheat mode, open the editor, or run a console command. The constant `0x01` byte is flipped to `0x00`. Belt and suspenders: even read paths we may not have traced see a clean `Map`, and games saved during the session don't carry the dirty bit.

### `playtime_unlocker.py`

`AchievementGui::refresh()` shows the "play more than 50% of total runtime" banner when `player_ticks < total_ticks / 2`. The script flips that conditional jump (`jae` → `jmp`) so the warning widget is always hidden.

The actual gameplay gate for low playtime is upstream of this — and is already bypassed by `achievement_unlocker.py`'s `allowed → true` patch. This script just removes the cosmetic nag.

## Usage

```bash
git clone https://github.com/<you>/factorio-binary-patches.git
cd factorio-binary-patches

# 1) Make sure Factorio isn't running
# 2) (Optional) edit FACTORIO_BINARY in each script if your install path differs

./achievement_unlocker.py
./playtime_unlocker.py
```

Useful flags (both scripts):

```
./achievement_unlocker.py --status   # check current state
./achievement_unlocker.py --dry-run  # preview without writing
./achievement_unlocker.py --restore  # restore from .bak
./achievement_unlocker.py --binary /path/to/factorio   # custom install path
```

## Where Factorio lives

Each script has a `FACTORIO_BINARY` variable near the top with a comment block listing common install locations. Default is the Steam-on-Linux path:

```
~/.local/share/Steam/steamapps/common/Factorio/bin/x64/factorio
```

If yours is elsewhere, either edit the variable or pass `--binary`.

## Steam updates

Steam will overwrite the patched binary on every Factorio update. Just re-run both scripts after — they detect the unpatched state and re-apply.

## Compatibility

Tested against Factorio **2.0.76 (build 84451, linux64, steam)** with Space Age. Should work on any version where Wube ships an unstripped Linux binary (every release for years). If Wube renames a function, the script will fail with a clear error pointing at which symbol went missing.

Windows / Proton are **not** supported — different binary format. For Windows there's [oorzkws/FactorioAchievementEnabler](https://github.com/oorzkws/FactorioAchievementEnabler).

## Safety / scope

- Only modifies your local copy of the binary. Doesn't touch saves, settings, or Steam data.
- Each script makes a `.bak` next to the binary the first time it runs. `--restore` puts the original back.
- Achievements you earn after patching register normally with Steam. Once Steam has recorded an achievement, it's permanent on your account regardless of future game state.
- Multiplayer: the patches affect only your local executable. They have no effect on other players or on which servers you can join — Factorio doesn't checksum the binary.

## License

MIT.

# Bubble Bai for the Codex terminal pet

72 raster poses, eight in each of the original nine rows. Same pearlescent
bubble-wrap suit, little black face, cyan eyes, and rounded proportions.
The original `spritesheet.png` remains unchanged as the reference and fallback.

## Install

```sh
sh pets/bubble-bai/install.sh
```

Installs `pet.json` and `spritesheet-upgraded.png` under
`${CODEX_HOME:-$HOME/.codex}/pets/bubble-bai/`. Open `/pets` and select
**Bubble Bai**. Restart Codex if the picker was already open.

The installer is idempotent and refuses to overwrite a differing installation.
Move an existing `bubble-bai` installation directory aside before upgrading.
To restore the original artwork and original timing after moving the upgrade aside:

```sh
sh pets/bubble-bai/install.sh --original
```

Both variants keep the `bubble-bai` identity. Installation is per-user, without sudo.
The NOSH setup wizard can continue calling the installer without arguments.
Standalone archives must include both manifests and both sheets.

**Terminal status:** the original was tested in Kitty. This upgrade was validated
offline; live Codex/Kitty playback and other terminals remain unverified.

**Disclaimer:** Using Codex with Kitty, pets, and voice is an escape hatch outside
the coverage of the eBPF run profile. Do not treat host terminal, pet, or voice
integrations as contained or fully monitored by that profile.

## Deliverables

- [Upgraded transparent PNG atlas](spritesheet-upgraded.png)
- [All nine states animated](previews/all-states.gif)
- [Labelled contact sheet](previews/contact-sheet.png)
- [Dark/light alpha inspection](previews/alpha-check.png)
- [Individual state GIFs](previews/)
- [Validation report](validation-upgraded.json)
- [Primary playback tracks](art/preview-tracks.json)
- [Image-generation prompts](art/prompts.json)

GIFs repeat primary tracks for inspection and use a flattened dark background.
The actual PNG retains soft RGBA transparency. In Codex idle loops; other tracks
fall back to idle. Directional movement, waiting, working, and review repeat three
times before settling.

## Changes

| Row | State | Original / upgraded unique poses | Artwork |
| --- | --- | --- | --- |
| 0 | idle | 6 / 8 | Gentle rise, head tilts, blink, relaxed holds |
| 1 | running-right | 8 / 8 | New stride poses, passing positions, small bounce |
| 2 | running-left | 8 / 8 | Left-facing sequence with separately rendered lighting |
| 3 | waving | 4 / 8 | Same paw raises, waves, lowers, settles |
| 4 | jumping | 5 / 8 | Anticipation, push-off, flight, landing, recovery |
| 5 | failed | 8 / 8 | Drooping eyes, seated reaction, crouched recovery |
| 6 | waiting | 6 / 8 | Glances, weight shifts, blink, questioning gesture |
| 7 | running | 6 / 8 | Busy/working: holds tablet, taps, examines, reacts |
| 8 | review | 6 / 8 | Focused eyes, curious head tilts, chin/paw gestures |

New raster artwork was made with built-in imagegen, using the original PNG as
the authoritative reference. It is not crossfaded/interpolated artwork or the
vector experiment. Recognizable original pose ideas are retained; the fallback
preserves the original pixels. The obsolete vector study and crossfade expander
were removed from this branch; Git history retains them.

Packing uses one scale per state, foot/hood registration, explicit jump offsets,
and premultiplied-alpha resizing. Low-alpha background residue is removed; fully
transparent pixels have zero RGB. Every cell has a three-pixel transparent gutter.
Timing holds repeat frame indices without synthesizing artwork.

## Renderer contract

Inspected upstream [model.rs](https://github.com/openai/codex/blob/5009a99dfc07830ddf7464c26f310a2b8532b55d/codex-rs/tui/src/pets/model.rs)
and [frames.rs](https://github.com/openai/codex/blob/5009a99dfc07830ddf7464c26f310a2b8532b55d/codex-rs/tui/src/pets/frames.rs).

- Required image dimensions: **1536 x 1872**. Grid: **8 x 9**, **192 x 208** cells.
- Default state lengths are 6, 8, 8, 4, 5, 8, 6, 6, 6. Filling spare cells alone
  does not make the renderer play them.
- Custom tracks support `frames`, `fps`, `loop`, and `fallback`. The upgraded
  manifest explicitly maps all eight cells in each row.
- Runtime aliases `move_right`, `move_left`, `wave`, `bounce`, and `sad`
  receive matching tracks.
- Repeated indices implement holds at each track's uniform FPS.
- The runtime cache key includes the image content hash.

No renderer patch or larger atlas is needed. Builds older than the inspected
custom-track implementation are not claimed compatible.

## Reproduce checks and previews

With Pillow and NumPy installed:

```sh
python3 pets/bubble-bai/build_previews.py
sh pets/bubble-bai/test-install.sh
```

Checks cover dimensions, RGBA, original checksum, all 72 nonempty unique frames,
soft edges, clear gutters, zero hidden RGB, state mappings, aliases, and decoded
GIF dimensions/timing. The script regenerates previews from the committed atlas,
not the artwork itself. `art/packing.json` records source hashes and registration.

## Iteration and remaining limitations

- Two stride corrections enlarged the bubbles and changed suit texture. Those
  attempts were rejected; the closer first renderings were retained.
- Initial silhouette-centering caused sideways drift during gestures. Final
  packing anchors standing gestures to feet and moving poses to the hood.
- Jump offsets were adjusted for cell clearance. Failure recovery revisits its
  crouched pose between sitting and standing.
- These are eight-pose animations with a stylized short stride, not a rigged
  continuous walk cycle. Fine bubble texture and facial highlights can shimmer
  between new renderings, especially when enlarged.
- Inspected every frame, chronological motion samples, loop seams, and dark/light
  composites. GIFs were rendered and decoded. Live terminal playback is the
  remaining integration check.

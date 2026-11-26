# Punkin terminal pet

A glowing orange jack-o-lantern with a curled green stalk and leafy vine legs,
based on the supplied `ANSI Pumpkin Pet Sprite Sheet.png`.

## Install

From the repository root:

```sh
sh pets/punkin/install.sh
```

Installs `pet.json` and `spritesheet.png` into
`${CODEX_HOME:-$HOME/.codex}/pets/punkin/`. Open `/pets` in Codex and select
**Punkin**. Restart Codex if the picker was already open.

Punkin has its own identity and can coexist with the other pets. Repeating an
identical installation is safe. The installer refuses to replace a differing
installation; move that directory aside before installing an update.

## Artwork and animation

- [Transparent atlas](spritesheet.png)
- [Animated preview of all states](previews/all-states.gif)
- [Labelled contact sheet](previews/contact-sheet.png)
- [Light/dark transparency inspection](previews/alpha-check.png)
- [Validation report](validation.json)

The atlas contains 72 poses in an 8 × 9 grid, with 192 × 208 cells, for an overall
size of 1536 × 1872. Rows are idle, walking right, walking left, waving, jumping,
failed/sad, waiting, busy (`running`), and review. Idle loops; other animations
return to idle. Runtime aliases share their corresponding animation tracks.

The original image is preserved unchanged. It contains a painted background and
labels rather than ready-to-use transparent cells. Imagegen was used to derive
transparent poses and extend them to nine animation states; these are new
reference-based renderings, not exact pixel extractions. The character retains
its pumpkin face, curled stalk, green legs, and warm internal glow. Some fine
texture and edge colors vary between poses.

`art/generated-poses.png` preserves the selected generated artwork.
`art/packing.json` records source coordinates, scaling, placement, and hashes.
`art/preview-tracks.json` records primary playback cycles. The PNG uses alpha
transparency; GIF previews are composited onto a dark background.

## Reproduce

Inside a container with Python 3, Pillow, and NumPy available:

```sh
python3 pets/punkin/build_atlas.py
python3 pets/punkin/build_previews.py
sh pets/punkin/test-install.sh
```

Packing preserves generated alpha and uses a common character scale, transparent
cell margins, and explicit jump offsets. Validation checks the atlas checksum,
72 unique poses, dimensions, transparent gutters, soft edges, animation tracks,
aliases, and decoded GIFs. If intentionally changing the artwork, update
`ATLAS_SHA256` in `build_previews.py` after reviewing the new atlas.

The installer test uses temporary directories and checks repeat installation,
paths with spaces, separate pet identities, and protection of existing changes.
Live terminal playback remains unverified.

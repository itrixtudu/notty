# FreeBSD Devil terminal pet

A red daemon with horns, sneakers, and a golden pitchfork. The supplied transparent
atlas contains 72 poses: eight each for idle, running right, running left, waving,
jumping, failed, waiting, working (`running`), and review.

## Install

From the repository root:

```sh
sh pets/freebsd-devil/install.sh
```

Installs `pet.json` and `spritesheet.png` into
`${CODEX_HOME:-$HOME/.codex}/pets/freebsd-devil/`. In Codex, open `/pets` and select
**FreeBSD Devil**. Restart Codex if the picker was already open.

The pet has its own identity and can coexist with Bubble Bai. Repeating an
identical installation is safe. A differing installation is preserved; move
that directory aside before installing the updated package. There is one version
and no installer options.

## Artwork and playback

- [Installed atlas](spritesheet.png): RGBA, 1536 × 1872, an 8 × 9 grid of 192 × 208 cells.
- [All states animated](previews/all-states.gif)
- [Labelled contact sheet](previews/contact-sheet.png)
- [Light/dark transparency inspection](previews/alpha-check.png)
- [Validation report](validation.json)
- [Source inventory and hashes](art/sources.json)

Your PNG artwork is preserved byte for byte, including the additional source
sheets in `previews/` and the duplicate `spritesheet-upgraded.png` supplied with
the package. Only `spritesheet.png` is installed. The inherited Bubble Bai prompts,
packing records, and alternate manifest were removed because they described a
different character.

The manifest explicitly plays all eight cells in every row. Idle loops; other
animations fall back to idle. Movement, waiting, working, and review repeat three
times before settling. Runtime aliases share their corresponding state tracks.
`art/preview-tracks.json` contains the primary cycles used for looping previews.
GIF previews use a dark background; the installed PNG retains transparency.

## Reproduce validation and previews

Inside a container with Python 3, Pillow, and NumPy available:

```sh
python3 pets/freebsd-devil/build_previews.py
sh pets/freebsd-devil/test-install.sh
```

The preview script checks the supplied atlas hash, geometry, all 72 unique poses,
transparent gutters, soft alpha edges, hidden RGB, animation indices, aliases,
and GIF decoding. It regenerates the previews and `validation.json`.
The installer test uses temporary directories and checks repeat installation,
paths with spaces, separate pet identities, and protection of local changes.

Live Codex/terminal playback remains unverified.

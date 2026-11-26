# Terminal pets

Pet packages live together here. Each pet directory contains its own manifest,
artwork, installer, previews, and package guide.

- [Bubble Bai](bubble-bai/README.md): bubble-wrap robot; install with `sh pets/bubble-bai/install.sh`.
- [FreeBSD Devil](freebsd-devil/README.md): red daemon with pitchfork; install with `sh pets/freebsd-devil/install.sh`.
- [Punkin](punkin/README.md): glowing jack-o-lantern; install with `sh pets/punkin/install.sh`.

Each installer places the selected pet under `${CODEX_HOME:-$HOME/.codex}/pets/`
for the current user. In Codex, open `/pets` and choose the installed pet.

# nosh-terminal-media

Tiny dependency-free Python library for **terminal-cell PNG blitting** using the Kitty graphics protocol, plus **local OGG playback** through `ffplay`.

Designed for Kitty and Ghostty. Python 3.9+. No SDL, no Python packages required.

## Install

From this folder:

```bash
python3 -m pip install .
# Ubuntu: sudo apt install ffmpeg  # for sound
```

## Example

```python
from nosh_terminal_media import TerminalMedia

media = TerminalMedia()
screen = media.surface()  # Surface(width=..., height=...) in cells
x, y = media.percent_position(1.0, 1.0, 12, 8)  # bottom right
sprite_id = media.blit('bubble-bai.png', x, y, 12, 8)
media.play_sound('squeek.ogg')

# To relocate: remove old placement, then re-upload or place again.
media.erase(sprite_id)
sprite_id = media.blit('bubble-bai.png', 0, 0, 12, 8)
```

`blit(path, x, y, width, height)` uses zero-based **cell** coordinates for the sprite's top-left corner, not pixels. The PNG is fitted by the terminal into the specified cell rectangle. `percent_position()` takes 0.0–1.0, relative to the remaining room after accounting for sprite size.

`place(image_id, x, y, width, height)` reuses an already uploaded image, but does not automatically erase older placements. `erase(image_id)` deletes the entire image and all its placements. To implement smooth movement, consider managing Kitty placement IDs separately in a future backend.

## Constraints

- Requires a terminal that supports the Kitty graphics protocol; there is no ANSI image fallback or capability handshake yet.
- `stdout` must be the actual terminal; when redirecting output, open `/dev/tty` in binary mode and pass it as `output`.
- `surface()` uses the controlling process's terminal size and may fall back to 80×24.
- `play_sound()` uses local `ffplay` and plays audio on the host executing the Python process. It does **not** transport audio over SSH or through Collab.
- Do not allow untrusted agents to write raw terminal control sequences; expose a validated presentation API in NOSH.

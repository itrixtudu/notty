#!/usr/bin/env python3
"""Validate the shipped atlas and reproduce review assets. Requires Pillow + NumPy.

Artwork is supplied by the user; this script never synthesizes animation frames.
GIF backgrounds are flattened for reliable playback. PNG artwork retains RGBA.
"""
from pathlib import Path
import hashlib
import json
import math

import numpy as np
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent
STATES = ['idle', 'running-right', 'running-left', 'waving', 'jumping',
          'failed', 'waiting', 'running', 'review']
ATLAS_SHA256 = '309f0168512bd8ada828ed31b07777bf8bb050dd978dd5b582000ad3456b7aeb'
CELL = (192, 208)
BG = (20, 25, 36)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def font(size):
    try:
        return ImageFont.truetype('DejaVuSans.ttf', size)
    except OSError:
        return ImageFont.load_default()


def save_gif(frames, target, duration):
    # One shared palette prevents per-frame palette flashing.
    sample = Image.new('RGB', (frames[0].width * 8, frames[0].height))
    for i in range(8):
        sample.paste(frames[round(i * (len(frames) - 1) / 7)], (i * frames[0].width, 0))
    palette = sample.quantize(colors=256)
    indexed = [f.quantize(palette=palette, dither=Image.Dither.NONE) for f in frames]
    indexed[0].save(target, save_all=True, append_images=indexed[1:],
                    duration=duration, loop=0, disposal=1, optimize=True)
    with Image.open(target) as gif:
        assert gif.n_frames > 1
        assert gif.size == frames[0].size
        elapsed = 0
        for i in range(gif.n_frames):
            gif.seek(i)
            elapsed += gif.info['duration']
    return {'frames': len(frames), 'encoded_frames': gif.n_frames,
            'size': list(frames[0].size), 'duration_ms': elapsed}


def main():
    manifest = json.loads((ROOT / 'pet.json').read_text())
    assert manifest['frame'] == {'width': 192, 'height': 208, 'columns': 8, 'rows': 9}
    path = ROOT / manifest['spritesheetPath']
    atlas = Image.open(path)
    assert atlas.mode == 'RGBA' and atlas.size == (1536, 1872)
    assert manifest['id'] == 'freebsd-devil'
    assert manifest['spritesheetPath'] == 'spritesheet.png'
    assert digest(path) == ATLAS_SHA256, 'Supplied atlas changed'
    frames = [atlas.crop((col * 192, row * 208, (col + 1) * 192, (row + 1) * 208))
              for row in range(9) for col in range(8)]
    cells = []
    for i, frame in enumerate(frames):
        rgba = np.asarray(frame)
        a = rgba[:, :, 3]
        bbox = frame.getbbox()
        assert bbox and np.count_nonzero(a) > 5000, f'Empty sprite {i}'
        assert not a[:3].any() and not a[-3:].any(), f'Vertical boundary {i}'
        assert not a[:, :3].any() and not a[:, -3:].any(), f'Horizontal boundary {i}'
        assert not rgba[a == 0, :3].any(), f'Hidden RGB residue {i}'
        assert np.count_nonzero((a > 0) & (a < 255)) > 50, f'No soft edge {i}'
        cells.append({'state': STATES[i // 8], 'column': i % 8, 'bbox': bbox,
                      'visible_pixels': int(np.count_nonzero(a)),
                      'soft_alpha_pixels': int(np.count_nonzero((a > 0) & (a < 255))),
                      'sha256': hashlib.sha256(frame.tobytes()).hexdigest()})
    assert len({c['sha256'] for c in cells}) == 72, 'Duplicate artwork cells'
    for name, track in manifest['animations'].items():
        assert track['frames'] and 0 < track['fps'] <= 60
        assert all(isinstance(i, int) and 0 <= i < 72 for i in track['frames'])
        assert track['fallback'] in manifest['animations']
    for row, name in enumerate(STATES):
        assert set(manifest['animations'][name]['frames']) == set(range(row * 8, row * 8 + 8))
    for alias, name in {'move_right': 'running-right', 'move_left': 'running-left',
                        'wave': 'waving', 'bounce': 'jumping', 'sad': 'failed'}.items():
        assert manifest['animations'][alias] == manifest['animations'][name]

    preview = ROOT / 'previews'
    preview.mkdir(exist_ok=True)
    # Labelled native-resolution atlas for individual frame review.
    contact = Image.new('RGB', (1688, 9 * 236 + 48), BG)
    draw = ImageDraw.Draw(contact)
    draw.text((20, 12), 'FREEBSD DEVIL / 72 POSES / 192 x 208 / supplied artwork',
              fill=(125, 224, 241), font=font(20))
    for row, state in enumerate(STATES):
        y = 48 + row * 236
        draw.text((12, y + 90), state, fill='white', font=font(14))
        for col in range(8):
            x = 148 + col * 192
            draw.rectangle((x, y, x + 191, y + 207), fill=(27, 34, 47), outline=(47, 62, 76))
            contact.paste(frames[row * 8 + col], (x, y), frames[row * 8 + col])
            draw.text((x + 6, y + 211), f'{row * 8 + col:02d} / {col + 1}',
                      fill=(161, 184, 196), font=font(12))
    contact.save(preview / 'contact-sheet.png', optimize=True)

    # Dark and light composites expose edge halos that transparency viewers hide.
    edges = Image.new('RGB', (192 * 9, 208 * 2))
    for row in range(9):
        for backdrop, color in enumerate([BG, (242, 242, 238)]):
            tile = Image.new('RGB', CELL, color)
            tile.paste(frames[row * 8], (0, 0), frames[row * 8])
            edges.paste(tile, (row * 192, backdrop * 208))
    edges.save(preview / 'alpha-check.png', optimize=True)

    tracks = json.loads((ROOT / 'art' / 'preview-tracks.json').read_text())
    gif_results = {}
    for state in STATES:
        track = tracks[state]
        rendered = []
        for index in track['frames']:
            tile = Image.new('RGB', (216, 244), BG)
            tile.paste(frames[index], (12, 24), frames[index])
            ImageDraw.Draw(tile).text((12, 5), state, fill=(125, 224, 241), font=font(14))
            rendered.append(tile)
        gif_results[state] = save_gif(rendered, preview / f'{state}.gif', round(1000 / track['fps']))

    # Grid uses exact authored track timing, repeatedly looping each primary track for inspection.
    grid = []
    for tick in range(300):
        canvas = Image.new('RGB', (648, 768), BG)
        draw = ImageDraw.Draw(canvas)
        draw.text((14, 10), 'FREEBSD DEVIL / all nine states / inspection loops',
                  fill=(125, 224, 241), font=font(18))
        for row, state in enumerate(STATES):
            track = tracks[state]
            index = track['frames'][math.floor(tick / 30 * track['fps']) % len(track['frames'])]
            x, y = (row % 3) * 216, (row // 3) * 244 + 36
            draw.text((x + 12, y + 5), state, fill=(174, 204, 216), font=font(14))
            canvas.paste(frames[index], (x + 12, y + 24), frames[index])
        grid.append(canvas)
    gif_results['all-states'] = save_gif(grid, preview / 'all-states.gif',
                                        [30, 30, 40] * 100)
    (ROOT / 'all-states.gif').write_bytes((preview / 'all-states.gif').read_bytes())
    # Extracted chronological samples permit deterministic frame-by-frame QA.
    strip = Image.new('RGB', (648 * 4, 768 * 2), BG)
    for i, tick in enumerate([0, 6, 12, 18, 24, 30, 36, 42]):
        strip.paste(grid[tick], ((i % 4) * 648, (i // 4) * 768))
    strip.save(preview / 'motion-samples.jpg', quality=92)

    report = {'ok': True, 'file': path.name, 'sha256': digest(path),
              'supplied_atlas_unchanged': True,
              'mode': atlas.mode, 'dimensions': list(atlas.size), 'grid': [8, 9],
              'cell': list(CELL), 'unique_artwork_frames': 72, 'transparent_gutter_px': 3,
              'hidden_rgb_residue_pixels': 0, 'manifest_tracks_valid': True,
              'cells': cells, 'gif_checks': gif_results,
              'scope': 'Atlas geometry, alpha, tracks, GIF decoding, and visual contact-sheet review; no live Kitty/Codex execution.'}
    (ROOT / 'validation.json').write_text(json.dumps(report, indent=2) + '\n')
    print(f'PASS: 72 unique RGBA frames; 14 valid animation tracks; {len(gif_results)} GIFs decoded.')


if __name__ == '__main__':
    main()

#!/usr/bin/env python3
"""Pack the generated transparent poses into the terminal's fixed cell geometry.

Requires Pillow. No new poses or background extraction are performed here.
"""
from pathlib import Path
import hashlib
import json
from PIL import Image

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT / 'art/generated-poses.png'
# Row boundaries in the generated sheet; its spacing is not a uniform grid.
ROWS = [0, 165, 296, 430, 565, 716, 855, 995, 1135, 1385]
CELL = (192, 208)


def main():
    source = Image.open(SOURCE)
    assert source.mode == 'RGBA' and source.size == (1136, 1385)
    poses, records = [], []
    for row in range(9):
        for col in range(8):
            box = (col * 142, ROWS[row], (col + 1) * 142, ROWS[row + 1])
            tile = source.crop(box)
            # Ignore nearly invisible generation residue when measuring layout.
            bounds = tile.getchannel('A').point(lambda a: 255 if a > 32 else 0).getbbox()
            assert bounds, (row, col)
            poses.append(tile.crop(bounds))
            records.append({'row': row, 'column': col, 'source_box': box,
                            'alpha_bounds': bounds})
    scale = min(168 / max(p.width for p in poses),
                164 / max(p.height for p in poses))
    atlas = Image.new('RGBA', (1536, 1872))
    for index, pose in enumerate(poses):
        row, col = divmod(index, 8)
        size = (round(pose.width * scale), round(pose.height * scale))
        # Pillow's premultiplied mode preserves the generated alpha while resizing.
        pose = pose.convert('RGBa').resize(size, Image.Resampling.LANCZOS).convert('RGBA')
        lift = [0, 2, 16, 28, 12, 0, 0, 0][col] if row == 4 else 0
        x, y = (192 - size[0]) // 2, 196 - size[1] - lift
        atlas.paste(pose, (col * 192 + x, row * 208 + y))
        records[index].update(scale=scale, placement=[x, y], flight_lift=lift)
    # Canonicalize invisible RGB without changing visible pixels or alpha.
    atlas.paste((0, 0, 0, 0), (0, 0), atlas.getchannel('A').point(lambda a: 255 if a == 0 else 0))
    atlas.save(ROOT / 'spritesheet.png', optimize=True)
    report = {'source': str(SOURCE.relative_to(ROOT)),
              'source_sha256': hashlib.sha256(SOURCE.read_bytes()).hexdigest(),
              'atlas_sha256': hashlib.sha256((ROOT / 'spritesheet.png').read_bytes()).hexdigest(),
              'cells': records}
    (ROOT / 'art/packing.json').write_text(json.dumps(report, indent=2) + '\n')
    print('Packed 72 poses into 1536 x 1872 RGBA atlas.')


if __name__ == '__main__':
    main()

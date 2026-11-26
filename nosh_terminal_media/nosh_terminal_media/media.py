"""Terminal-cell blitting via Kitty graphics protocol; local OGG audio via ffplay.

Coordinates are zero-based and refer to the upper-left cell of a placement.
Kitty graphics support must be provided by the terminal (Kitty/Ghostty).
"""
from __future__ import annotations
import base64
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Optional, Union

PathLike = Union[str, os.PathLike]

class AudioUnavailable(RuntimeError):
    pass

@dataclass(frozen=True)
class Surface:
    width: int
    height: int

class TerminalMedia:
    def __init__(self, output: Optional[BinaryIO] = None):
        self.output = output if output is not None else sys.stdout.buffer
        self._next_id = 1

    @staticmethod
    def surface() -> Surface:
        s = shutil.get_terminal_size(fallback=(80, 24))
        return Surface(s.columns, s.lines)

    @staticmethod
    def percent_position(x_pct: float, y_pct: float, sprite_width: int, sprite_height: int,
                         surface: Optional[Surface] = None) -> tuple[int, int]:
        """Percentages in [0,1]; 1.0 aligns the sprite's far edge with the screen edge."""
        s = surface or TerminalMedia.surface()
        x = round(max(0, s.width - sprite_width) * max(0.0, min(1.0, x_pct)))
        y = round(max(0, s.height - sprite_height) * max(0.0, min(1.0, y_pct)))
        return x, y

    def _command(self, params: str, payload: bytes = b'') -> None:
        self.output.write(b'\x1b_G' + params.encode('ascii') + b';' + payload + b'\x1b\\')

    def blit(self, path: PathLike, x: int, y: int, width: int, height: int,
             image_id: Optional[int] = None) -> int:
        """Transmit a PNG and display at (x,y) in a width x height cell rectangle.

        Uses cursor save/restore and C=1. For animation, upload once and use place().
        Image ID is returned for subsequent placement/deletion.
        """
        if min(x, y) < 0 or min(width, height) < 1:
            raise ValueError('x/y must be >=0; width/height must be >=1')
        data = Path(path).read_bytes()
        if not data.startswith(b'\x89PNG\r\n\x1a\n'):
            raise ValueError('Kitty f=100 requires a PNG image')
        ident = image_id if image_id is not None else self._next_id
        if image_id is None:
            self._next_id += 1
        encoded = base64.b64encode(data)
        self.output.write(b'\x1b7')
        self.output.write(f'\x1b[{y + 1};{x + 1}H'.encode('ascii'))
        for offset in range(0, len(encoded), 4096):
            chunk = encoded[offset:offset + 4096]
            more = 1 if offset + 4096 < len(encoded) else 0
            if offset == 0:
                self._command(f'a=T,f=100,i={ident},c={width},r={height},C=1,m={more}', chunk)
            else:
                self._command(f'm={more}', chunk)
        self.output.write(b'\x1b8')
        self.output.flush()
        return ident

    def place(self, image_id: int, x: int, y: int, width: int, height: int) -> None:
        """Place an already uploaded image without retransmitting image data.

        Existing placements remain until erased; erase before moving a single sprite.
        """
        if min(x, y) < 0 or min(width, height) < 1:
            raise ValueError('invalid placement geometry')
        self.output.write(b'\x1b7')
        self.output.write(f'\x1b[{y + 1};{x + 1}H'.encode('ascii'))
        self._command(f'a=p,i={image_id},c={width},r={height},C=1')
        self.output.write(b'\x1b8')
        self.output.flush()

    def erase(self, image_id: int) -> None:
        """Delete image and all its placements from terminal storage."""
        self._command(f'a=d,d=I,i={image_id}')
        self.output.flush()

    @staticmethod
    def play_sound(path: PathLike, *, wait: bool = False) -> subprocess.Popen:
        """Play local OGG (or other ffplay-supported media) without a video window.

        Playback occurs on the machine executing Python, NOT the SSH client.
        """
        executable = shutil.which('ffplay')
        if not executable:
            raise AudioUnavailable('ffplay not found; install ffmpeg')
        filename = str(Path(path).expanduser().resolve(strict=True))
        proc = subprocess.Popen([executable, '-nodisp', '-autoexit', '-loglevel', 'error',
                                 '-nostats', filename],
                                stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL)
        if wait:
            proc.wait()
        return proc

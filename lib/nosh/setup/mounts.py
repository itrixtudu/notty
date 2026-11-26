"""Explicit host-folder presets shared by Setup's model, editor, and launcher."""

from dataclasses import dataclass
import os
from pathlib import Path


@dataclass(frozen=True)
class HostMount:
    id: str
    label: str
    relative_path: str
    mode: str

    @property
    def display_path(self):
        return "~/" + self.relative_path

    @property
    def access(self):
        return "read-only" if self.mode == "ro" else "read/write"


PRESETS = (
    HostMount("arduino-packages", "Arduino packages", ".arduino15", "ro"),
    HostMount("arduino-sketchbook", "Arduino sketchbook", "Arduino", "ro"),
    HostMount("node-modules", "Node modules", "node_modules", "ro"),
    HostMount("zig", "Zig tools", "zig-x86_64", "ro"),
    HostMount("durdraw", "durdraw settings", ".durdraw", "rw"),
    HostMount("notty-settings", "Notty settings", ".config/notty", "rw"),
)
BY_ID = {preset.id: preset for preset in PRESETS}


def selection(value, phase, mode):
    if not isinstance(value, (list, tuple)) or any(
            not isinstance(item, str) or item not in BY_ID for item in value):
        raise ValueError("hostMounts must list supported host-folder presets: " + ", ".join(BY_ID))
    if len(value) != len(set(value)):
        raise ValueError("hostMounts must not contain duplicates")
    if value and (phase != "dev" or mode != "unmanaged"):
        raise ValueError("hostMounts require unmanaged DEV; clear the tool-folder selections or change mode")
    return tuple(BY_ID[item] for item in value)


def sources(presets):
    """Resolve only selected directories; never create a missing source."""
    result = []
    for preset in presets:
        source = Path.home() / preset.relative_path
        if source.is_symlink() or source.resolve() != source:
            raise ValueError(f"Selected {preset.label} folder uses a symlink: {source}")
        if not source.is_dir():
            raise ValueError(f"Selected {preset.label} folder is missing or not a directory: {source}. "
                             "Provide the directory or uncheck it under Mounts and host access.")
        access = os.R_OK | os.X_OK | (os.W_OK if preset.mode == "rw" else 0)
        if not os.access(source, access):
            raise ValueError(f"Selected {preset.label} folder is not accessible for {preset.access}: {source}")
        result.append((preset, source))
    return tuple(result)

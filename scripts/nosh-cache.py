#!/usr/bin/env python3
from pathlib import Path
import subprocess
import sys
sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'lib'))
from nosh.tool_cache import main
try:
    sys.exit(main())
except (OSError, ValueError, subprocess.SubprocessError) as error:
    print(f'nosh cache: {error}', file=sys.stderr)
    sys.exit(2)

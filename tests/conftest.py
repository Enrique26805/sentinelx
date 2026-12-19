"""Test setup: every test run gets its own freshly generated synthetic lab.

The lab is written to a temporary folder and SENTINELX_DATA_DIR points there,
so tests never depend on (or overwrite) the developer's own data/ folder.
"""

import os
import tempfile
from pathlib import Path

from sentinelx.synthetic.generate import write_lab

_LAB_DIR = tempfile.TemporaryDirectory(prefix="sentinelx-test-lab-")
os.environ["SENTINELX_DATA_DIR"] = _LAB_DIR.name
write_lab(Path(_LAB_DIR.name))

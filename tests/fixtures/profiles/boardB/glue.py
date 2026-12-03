import subprocess
import sys
from pathlib import Path

tool = Path(__file__).resolve().parents[2] / "fake_tool.py"
raise SystemExit(subprocess.call([sys.executable, "-B", str(tool), *sys.argv[1:]]))

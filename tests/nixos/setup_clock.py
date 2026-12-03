"""Set a disposable guest's real kernel clock inside the fixture policy window."""

from datetime import datetime
import json
from pathlib import Path
import subprocess
import sys

policy = json.loads(Path(sys.argv[1]).read_text())
lower = datetime.fromisoformat(policy["not_before"].replace("Z", "+00:00")).timestamp()
upper = datetime.fromisoformat(policy["expires_at"].replace("Z", "+00:00")).timestamp()
assert upper - lower > 600
subprocess.run([sys.argv[2], str(int((lower + upper) / 2))], check=True)

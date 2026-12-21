"""Die logind-Scope aus dem cgroup-v2-Prozesspfad ermitteln."""
from pathlib import Path
import re

from .rdpeusb import require


def logind_scope(pid):
    groups = Path(f"/proc/{pid}/cgroup").read_text(encoding="utf-8").splitlines()
    matches = [re.search(r"(?:^|/)(session-[a-zA-Z0-9]+\.scope)(?:/|$)", line[3:])
               for line in groups if line.startswith("0::")]
    require(len(matches) == 1 and matches[0] is not None, "outside-logind-session")
    return matches[0][1]

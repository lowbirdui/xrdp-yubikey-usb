"""Plasma-Quellen prüfen oder mit --ausgabe VERZEICHNIS archivieren."""
from pathlib import Path
import sys


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "packaging" / "pilot"))
    from source_archive import PLASMA, main

    main(PLASMA)

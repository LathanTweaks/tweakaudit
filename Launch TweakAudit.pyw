"""Double-click on Windows after following the README's one-time setup."""
import sys
from pathlib import Path


def launch():
    sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))
    from tweakaudit.gui import main

    return main()


if __name__ == "__main__":
    raise SystemExit(launch())

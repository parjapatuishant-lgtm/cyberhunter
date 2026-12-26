"""Allow running CyberHunter via `python3 -m cyberhunter`."""

import sys
from .cli import main

if __name__ == "__main__":
    sys.exit(main())

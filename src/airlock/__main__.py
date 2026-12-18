"""Allow running via `python3 -m airlock`."""

import sys
from airlock.cli import main

if __name__ == "__main__":
    sys.exit(main())

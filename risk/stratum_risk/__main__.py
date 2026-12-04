"""Module entrypoint for `python -m stratum_risk`."""

import sys

from stratum_risk.cli import main

if __name__ == "__main__":
    sys.exit(main())

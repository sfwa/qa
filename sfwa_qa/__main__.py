"""Module entrypoint for `python3 -m sfwa_qa`."""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())

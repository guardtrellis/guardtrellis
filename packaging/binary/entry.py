"""Entry point for the frozen `guardtrellis` binary."""

import sys

from guardtrellis._cli import main

if __name__ == "__main__":
    sys.exit(main())

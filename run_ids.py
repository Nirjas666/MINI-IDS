#!/usr/bin/env python3
"""Run Mini IDS from a clone, without installing it. See --help for options."""

import sys

from mini_ids.cli import main

if __name__ == "__main__":
    sys.exit(main())

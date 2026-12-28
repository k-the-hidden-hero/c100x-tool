# SPDX-License-Identifier: MIT
# Copyright (c) 2026 c100x Contributors

"""Module entrypoint for ``python3 -m c100x``."""

from __future__ import annotations

import sys

from c100x.cli import main

if __name__ == "__main__":
    sys.exit(main())

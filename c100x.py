#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 c100x Contributors

"""Backward-compatible CLI shim for the ``c100x`` package."""

from __future__ import annotations

import sys

from c100x.cli import main

if __name__ == "__main__":
    sys.exit(main())

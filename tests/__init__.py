# SPDX-License-Identifier: MIT
# Copyright (c) 2026 c100x Contributors

"""Shared test constants for the c100x test suite."""

from __future__ import annotations

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

VALID_TEST_KEY = (
    "ssh-ed25519 "
    "AAAAC3NzaC1lZDI1NTE5AAAAIGx0ZXN0a2V5ZGF0YWZvcnVuaXR0ZXN0c29ubHkxMjM0 "
    "test@example"
)

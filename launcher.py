#!/usr/bin/env python3
"""Portable entry point used by both local checkout and installed release."""
from cooler.cli import main

if __name__ == "__main__":
    raise SystemExit(main())

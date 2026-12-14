#!/usr/bin/env python3
"""Print a manifest's kind (`oas` or `ai-gateway`); the workflows use it to pick the toolchain."""
import sys

from common import load_manifest

print(load_manifest(sys.argv[1])["kind"])

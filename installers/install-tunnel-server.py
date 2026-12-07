#!/usr/bin/env python3
"""Owner-root entry point for the scoped SSH server policy."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from installers.tunnel_server import main

raise SystemExit(main())

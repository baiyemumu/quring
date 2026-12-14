"""pytest conftest: make the repo root importable so tests can
``from qam_node.crypto import ...`` regardless of the invocation cwd.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

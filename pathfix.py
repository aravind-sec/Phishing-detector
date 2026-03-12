"""
Import this at the top of any module to ensure the project root
is always on sys.path, no matter how python was invoked.
"""
import sys
import os

ROOT = os.path.dirname(os.path.abspath(__file__))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

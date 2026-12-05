#!/usr/bin/env python3
"""Validate an owner checkout with the CLI from the admitted platform."""
import argparse
import subprocess
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--owner', type=Path, required=True)
parser.add_argument('--tools', type=Path, required=True)
args = parser.parse_args()
subprocess.run(['python3', '-m', 'lanrith', 'validate-owner', '--owner', str(args.owner.resolve())],
               cwd=args.tools, check=True)

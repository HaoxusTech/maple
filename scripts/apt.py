#!/usr/bin/python3 -I
"""Explain the sandbox's unsupported package-installation commands."""

import sys


def main():
    print('Package installation is not supported in the Maple sandbox. '
          'Required tools must be preinstalled in the worker image.',file=sys.stderr)
    return 1


if __name__=='__main__': raise SystemExit(main())

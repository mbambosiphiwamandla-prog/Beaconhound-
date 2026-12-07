#!/usr/bin/env python3
"""Entry point: python3 beaconhound.py capture.pcap [--format json]"""
import sys

from beaconhound.cli import main

if __name__ == "__main__":
    sys.exit(main())

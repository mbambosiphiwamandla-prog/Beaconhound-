"""Command-line interface."""
import argparse
import os
import sys

from . import report
from .detect import analyze
from .pcap import PcapError, read_pcap

FORMATS = {"text": report.to_text, "json": report.to_json, "sarif": report.to_sarif}


def _pcap_files(paths):
    for path in paths:
        if os.path.isdir(path):
            for name in sorted(os.listdir(path)):
                if name.endswith(".pcap"):
                    yield os.path.join(path, name)
        else:
            yield path


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="beaconhound",
        description="Offline PCAP analyzer that hunts for port scans, beaconing, "
                    "DNS tunneling and cleartext credentials.")
    parser.add_argument("paths", nargs="+", help="pcap files or directories of them")
    parser.add_argument("--format", choices=sorted(FORMATS), default="text")
    parser.add_argument("--output", help="write the report to this file instead of stdout")
    args = parser.parse_args(argv)

    results = []
    for path in _pcap_files(args.paths):
        try:
            packets = list(read_pcap(path))
        except (PcapError, OSError) as e:
            print(f"error: {e}", file=sys.stderr)
            continue
        score, findings = analyze(packets)
        results.append((path, score, findings))

    if not results:
        print("error: no readable pcap files", file=sys.stderr)
        return 1
    out = FORMATS[args.format](results)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(out + "\n")
    else:
        print(out)
    return 0


if __name__ == "__main__":
    sys.exit(main())

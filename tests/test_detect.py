import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from beaconhound.detect import analyze
from beaconhound.pcap import PcapError, read_pcap
from samples import make_sample_pcap as gen


def scan(builder):
    d = tempfile.mkdtemp()
    path = os.path.join(d, "t.pcap")
    gen.write_pcap(path, builder())
    with open(path):  # leak guard: ensure file closes on read below
        pass
    return analyze(list(read_pcap(path)))


class TestDetections(unittest.TestCase):
    def test_normal_traffic_is_clean(self):
        score, findings = scan(gen.normal_traffic)
        self.assertEqual(findings, [])
        self.assertEqual(score, 0)

    def test_port_scan(self):
        score, findings = scan(gen.port_scan)
        self.assertTrue(any(f.rule_id == "BH001" for f in findings))
        self.assertGreaterEqual(score, 30)

    def test_beacon(self):
        score, findings = scan(gen.beacon)
        self.assertTrue(any(f.rule_id == "BH002" for f in findings))

    def test_dns_tunnel(self):
        score, findings = scan(gen.dns_tunnel)
        self.assertTrue(any(f.rule_id == "BH003" for f in findings))

    def test_cleartext_creds_masked(self):
        score, findings = scan(gen.cleartext)
        creds = [f for f in findings if f.rule_id == "BH004"]
        self.assertGreaterEqual(len(creds), 2)
        blob = " ".join(f.detail for f in creds)
        self.assertNotIn("cGFzc3dvcmQ", blob.replace("YWR*", ""))  # token masked
        self.assertNotIn("s3cretftp", blob)  # password masked

    def test_score_capped_at_100(self):
        # combined attack capture cannot exceed 100
        d = tempfile.mkdtemp()
        path = os.path.join(d, "all.pcap")
        pkts = gen.port_scan() + gen.dns_tunnel() + gen.cleartext() + gen.beacon()
        gen.write_pcap(path, pkts)
        score, _ = analyze(list(read_pcap(path)))
        self.assertEqual(score, 100)

    def test_bad_file_raises(self):
        d = tempfile.mkdtemp()
        path = os.path.join(d, "bad.pcap")
        with open(path, "wb") as f:
            f.write(b"not a pcap at all, just text")
        with self.assertRaises(PcapError):
            list(read_pcap(path))

    def test_short_file_raises(self):
        d = tempfile.mkdtemp()
        path = os.path.join(d, "tiny.pcap")
        with open(path, "wb") as f:
            f.write(b"\xd4\xc3")
        with self.assertRaises(PcapError):
            list(read_pcap(path))


if __name__ == "__main__":
    unittest.main()

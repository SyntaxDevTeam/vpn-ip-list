import io
import json
import pathlib
import sys
import tarfile
import tempfile
import unittest
from ipaddress import ip_address, ip_network

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import build


def nets(*texts):
    return [ip_network(text) for text in texts]


def archive(files):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w:gz") as tar:
        for name, content in files.items():
            data = content.encode()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return raw.getvalue()


def provider(*ips):
    return json.dumps({"version": 1, "servers": [{"hostname": "1.1.1.1", "ips": list(ips)}]})


class Reading(unittest.TestCase):
    def test_only_public_addresses_from_ips_fields_are_used(self):
        data = archive({
            "x-main/pkg/servers/one.json": provider("8.8.8.8", "10.0.0.1", "127.0.0.1", "2606:4700::1", "fe80::1", "bad"),
            "x-main/pkg/servers/manifest.json": '{"one": {"filepath": "/one.json"}}',
            "x-main/README.md": "9.9.9.9",
        })
        self.assertEqual(build.read_providers(data), {"one": {ip_address("8.8.8.8"), ip_address("2606:4700::1")}})

    def test_archive_without_providers_is_an_error(self):
        with self.assertRaises(build.Held):
            build.read_providers(archive({"x-main/README.md": "x"}))


class Combining(unittest.TestCase):
    def test_three_addresses_make_a_whole_network_and_two_do_not(self):
        addresses = {ip_address(a) for a in ("8.8.8.1", "8.8.8.2", "8.8.8.3", "9.9.9.1", "9.9.9.2")}
        self.assertEqual(build.combine(addresses, [], []), nets("8.8.8.0/24", "9.9.9.1/32", "9.9.9.2/32"))

    def test_ipv6_addresses_never_become_ranges(self):
        addresses = {ip_address(f"2606:4700::{n}") for n in range(1, 6)}
        self.assertEqual(len(build.combine(addresses, [], [])), 5)

    def test_removal_splits_a_network_and_wins_over_addition(self):
        addresses = {ip_address(f"8.8.8.{n}") for n in (1, 2, 3)}
        result = build.combine(addresses, nets("8.8.8.77/32", "9.9.9.0/24"), nets("8.8.8.77/32", "9.9.9.0/24"))
        self.assertFalse(build.covers(result, ip_address("8.8.8.77")))
        self.assertTrue(build.covers(result, ip_address("8.8.8.76")))
        self.assertTrue(build.covers(result, ip_address("8.8.8.78")))
        self.assertFalse(build.covers(result, ip_address("9.9.9.9")))
        self.assertEqual(sum(n.num_addresses for n in result), 255)

    def test_removed_range_also_drops_smaller_entries(self):
        self.assertEqual(build.combine({ip_address("8.8.8.1")}, [], nets("8.8.0.0/16")), [])


class ManualFiles(unittest.TestCase):
    def test_entries_need_a_date_and_reason(self):
        text = "# header\n\n8.8.8.0/24 # 2026-12-23 Example VPN, issue 1\n"
        self.assertEqual(build.parse_manual(text, "add.txt"), nets("8.8.8.0/24"))
        for bad in ("8.8.8.8", "8.8.8.8 # no date", "8.8.8.8 # 2026-13-40 reason", "8.8.8.8 # 2026-12-23", "host # 2026-12-23 reason",
                    "8.8.8.1/24 # 2026-12-23 host bits", "8.0.0.0/8 # 2026-12-23 too wide", "2606::/16 # 2026-12-23 too wide"):
            with self.assertRaises(ValueError, msg=bad):
                build.parse_manual(bad, "add.txt")


class Safeguards(unittest.TestCase):
    def setUp(self):
        self.stats = {"one": 100, "two": 50}
        self.old = nets("8.8.8.0/24", "9.9.9.0/24")
        self.controls = [ip_address("1.2.3.4")] * 1000

    def problems(self, stats=None, new=None, controls=None, previous=True):
        return build.find_problems(stats or self.stats, new or self.old, self.stats if previous else None,
                                   self.old if previous else None, controls or self.controls)

    def test_unchanged_data_has_no_problems(self):
        self.assertEqual(self.problems(), [])

    def test_provider_losing_more_than_half_or_everything_is_held(self):
        self.assertEqual(self.problems(stats={"one": 50, "two": 50}), [])
        self.assertEqual(len(self.problems(stats={"one": 49, "two": 50})), 1)
        self.assertEqual(len(self.problems(stats={"two": 50})), 1)

    def test_total_change_over_30_percent_is_held_in_both_directions(self):
        self.assertEqual(self.problems(new=self.old + nets("7.7.7.0/25")), [])
        self.assertEqual(len(self.problems(new=self.old + nets("7.7.7.0/24"))), 1)
        self.assertEqual(len(self.problems(new=nets("8.8.8.0/24"))), 1)

    def test_same_size_but_different_addresses_is_a_change(self):
        self.assertEqual(len(self.problems(new=nets("7.7.7.0/24", "6.6.6.0/24"))), 1)

    def test_too_many_home_connections_are_held(self):
        home = [ip_address("8.8.8.1")]
        self.assertEqual(self.problems(controls=home * 5 + self.controls[:995]), [])
        self.assertEqual(len(self.problems(controls=home * 6 + self.controls[:994])), 1)

    def test_missing_previous_list_needs_approval(self):
        self.assertEqual(len(self.problems(previous=False)), 1)


class Publishing(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.output = pathlib.Path(self.temporary.name)
        self.providers = {"one": {ip_address(f"8.8.{a}.{b}") for a in range(40) for b in (1, 2)} |
                                 {ip_address(f"2606:4700::{n:x}") for n in range(1, 30)}}
        self.controls = [ip_address("1.2.3.4")] * 1000
        self.minimums = build.MINIMUM_LINES
        build.MINIMUM_LINES = {4: 10, 6: 10}
        self.addCleanup(lambda: setattr(build, "MINIMUM_LINES", self.minimums))

    def publish(self, providers=None, controls=None, approve=False, today="2026-12-23"):
        return build.publish(providers or self.providers, [], [], self.controls if controls is None else controls, self.output, approve, today)

    def test_first_list_needs_approval_then_updates_run_alone(self):
        with self.assertRaises(build.Held):
            self.publish()
        self.assertFalse((self.output / "vpn-ipv4.txt").exists())
        self.assertTrue(self.publish(approve=True))
        text = (self.output / "vpn-ipv4.txt").read_text()
        self.assertIn("2026-12-23", text)
        self.assertIn("Quentin McGaw", text)
        self.assertIn("\n8.8.0.1\n", text)
        self.assertFalse(self.publish(today="2026-12-24"), "nothing changed, so nothing to publish")
        self.assertEqual((self.output / "vpn-ipv4.txt").read_text(), text)

    def test_held_update_keeps_the_old_files(self):
        self.publish(approve=True)
        before = (self.output / "vpn-ipv4.txt").read_text()
        with self.assertRaises(build.Held):
            self.publish(providers={"one": {ip_address(f"7.7.7.{n}") for n in range(1, 30)}})
        self.assertEqual((self.output / "vpn-ipv4.txt").read_text(), before)

    def test_approval_never_covers_missing_controls_or_a_tiny_list(self):
        with self.assertRaises(build.Held):
            self.publish(controls=[], approve=True)
        with self.assertRaises(build.Held):
            self.publish(providers={"one": {ip_address("8.8.8.8")}}, approve=True)


if __name__ == "__main__":
    unittest.main()

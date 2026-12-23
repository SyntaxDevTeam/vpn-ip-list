"""Builds the SyntaxDevTeam list of commercial VPN addresses. Standard library only."""
import argparse
import bisect
import datetime
import io
import json
import pathlib
import re
import sys
import tarfile
import urllib.request
from collections import Counter
from ipaddress import ip_address, ip_network

SOURCE = "https://codeload.github.com/qdm12/gluetun-servers/tar.gz/refs/heads/main"
CONTROLS = "https://atlas.ripe.net/api/v2/probes/?status=1&is_public=true&tags=home&page_size=500&fields=address_v4&page={}"
CONTROL_PAGES = 6
DENSE_NETWORK = 3            # addresses in one /24 that make the whole /24 a VPN network
MAXIMUM_PROVIDER_LOSS = 0.5
MAXIMUM_CHANGE = 0.3
MAXIMUM_CONTROL_HITS = 0.005
MINIMUM_CONTROLS = 1000
MINIMUM_LINES = {4: 1000, 6: 100}
WIDEST_MANUAL = {4: 16, 6: 32}
MAXIMUM_DOWNLOAD = 50 * 1024 * 1024
MANUAL_ENTRY = re.compile(r"^(\S+)\s+#\s+(\d{4}-\d{2}-\d{2})\s+(\S.*)$")


class Held(Exception):
    """Publishing is stopped; the previously published list stays in place."""


def download(url):
    request = urllib.request.Request(url, headers={"User-Agent": "vpn-ip-list-builder"})
    with urllib.request.urlopen(request, timeout=60) as response:
        data = response.read(MAXIMUM_DOWNLOAD + 1)
    if len(data) > MAXIMUM_DOWNLOAD:
        raise Held(f"download is too large: {url}")
    return data


def find_ips(value):
    """Yields entries of every "ips" field, so gateways or host names elsewhere are never picked up."""
    if isinstance(value, dict):
        for key, item in value.items():
            if key == "ips" and isinstance(item, list):
                yield from item
            else:
                yield from find_ips(item)
    elif isinstance(value, list):
        for item in value:
            yield from find_ips(item)


def public_address(text):
    try:
        address = ip_address(text)
    except ValueError:
        return None
    return address if address.is_global and not address.is_multicast else None


def read_providers(archive):
    """Returns {provider: addresses}. Files are read in memory and never unpacked to disk."""
    providers = {}
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
        for member in tar:
            path = pathlib.PurePosixPath(member.name)
            if member.isfile() and path.suffix == ".json" and path.parts[-3:-1] == ("pkg", "servers"):
                addresses = {public_address(text) for text in find_ips(json.load(tar.extractfile(member)))} - {None}
                if addresses:
                    providers[path.stem] = addresses
    if not providers:
        raise Held("the source contains no providers")
    return providers


def parse_manual(text, name):
    """Every manual entry needs a date and a reason: `8.8.8.0/24 # 2026-12-23 Example VPN, issue 1`."""
    networks = []
    for number, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        match = MANUAL_ENTRY.match(line)
        if not match:
            raise ValueError(f"{name}:{number}: expected 'address # YYYY-MM-DD reason'")
        datetime.date.fromisoformat(match[2])
        network = ip_network(match[1])
        if network.prefixlen < WIDEST_MANUAL[network.version]:
            raise ValueError(f"{name}:{number}: {network} is too wide")
        networks.append(network)
    return networks


def order(network):
    return network.version, int(network.network_address), network.prefixlen


def combine(addresses, additions, removals):
    per_network = Counter(int(a) >> 8 for a in addresses if a.version == 4)
    networks = {ip_network((key << 8, 24)) for key, count in per_network.items() if count >= DENSE_NETWORK}
    networks |= {ip_network(address) for address in addresses} | set(additions)
    for removal in removals:
        kept = set()
        for network in networks:
            if network.version != removal.version or not network.overlaps(removal):
                kept.add(network)
            elif removal != network and removal.subnet_of(network):
                kept.update(network.address_exclude(removal))
        networks = kept
    result = []
    for network in sorted(networks, key=order):  # a wider network always comes first
        if not result or result[-1].version != network.version or not network.subnet_of(result[-1]):
            result.append(network)
    return result


def intervals(networks, version):
    merged = []
    for network in sorted((n for n in networks if n.version == version), key=order):
        first, last = int(network.network_address), int(network.broadcast_address)
        if merged and first <= merged[-1][1] + 1:
            merged[-1][1] = max(merged[-1][1], last)
        else:
            merged.append([first, last])
    return merged


def size(spans):
    return sum(last - first + 1 for first, last in spans)


def changed_share(old, new, version):
    """Added plus removed addresses, relative to the old list."""
    before, after = intervals(old, version), intervals(new, version)
    if not before:
        return 1.0 if after else 0.0
    common = left = right = 0
    while left < len(before) and right < len(after):
        first = max(before[left][0], after[right][0])
        last = min(before[left][1], after[right][1])
        common += max(0, last - first + 1)
        if before[left][1] < after[right][1]:
            left += 1
        else:
            right += 1
    return (size(before) + size(after) - 2 * common) / size(before)


def covers(networks, address):
    spans = intervals(networks, address.version)
    index = bisect.bisect_right(spans, int(address), key=lambda span: span[0]) - 1
    return index >= 0 and int(address) <= spans[index][1]


def find_problems(stats, networks, previous_stats, previous, controls):
    """Suspicious results that a person may approve after looking at them."""
    problems = []
    if previous is None or previous_stats is None:
        problems.append("there is no previous list to compare with")
    else:
        for name, before in sorted(previous_stats.items()):
            if stats.get(name, 0) < before * MAXIMUM_PROVIDER_LOSS:
                problems.append(f"{name} dropped from {before} to {stats.get(name, 0)} addresses")
        for version in (4, 6):
            share = changed_share(previous, networks, version)
            if share > MAXIMUM_CHANGE:
                problems.append(f"the IPv{version} list changed by {share:.0%}")
    spans = intervals(networks, 4)
    starts = [first for first, _ in spans]
    hits = 0
    for control in controls:
        index = bisect.bisect_right(starts, int(control)) - 1
        hits += index >= 0 and int(control) <= spans[index][1]
    if hits > len(controls) * MAXIMUM_CONTROL_HITS:
        problems.append(f"{hits} of {len(controls)} home connections are on the list")
    return problems


def read_list(path):
    lines = (line.split("#")[0].strip() for line in path.read_text().splitlines())
    return [ip_network(line) for line in lines if line]


def body(networks, version):
    return "".join(f"{n.network_address if n.prefixlen == n.max_prefixlen else n}\n" for n in networks if n.version == version)


def publish(providers, additions, removals, controls, output, approve, today):
    """Writes the lists. Returns False when nothing changed and raises Held when the result is not trusted."""
    networks = combine(set().union(*providers.values()), additions, removals)
    for version, minimum in MINIMUM_LINES.items():
        lines = sum(n.version == version for n in networks)
        if lines < minimum:
            raise Held(f"the IPv{version} list has only {lines} entries")
    if len(controls) < MINIMUM_CONTROLS:
        raise Held(f"only {len(controls)} home connections are available for the check")
    files = {version: output / f"vpn-ipv{version}.txt" for version in (4, 6)}
    stats_file = output / "stats.json"
    exists = stats_file.exists() and all(file.exists() for file in files.values())
    previous = [n for file in files.values() for n in read_list(file)] if exists else None
    previous_stats = json.loads(stats_file.read_text()) if exists else None
    stats = {name: len(addresses) for name, addresses in sorted(providers.items())}
    problems = find_problems(stats, networks, previous_stats, previous, controls)
    if problems and not approve:
        raise Held("; ".join(problems))
    for problem in problems:
        print(f"Approved manually: {problem}")
    if exists and stats == previous_stats and all(body(previous, v) == body(networks, v) for v in files):
        return False
    output.mkdir(parents=True, exist_ok=True)
    for version, file in files.items():
        file.write_text(
            f"# SyntaxDevTeam VPN list, IPv{version}, {today}\n"
            "# Addresses of commercial VPN services. A missing address is not proof that it is not a VPN.\n"
            "# Based on https://github.com/qdm12/gluetun-servers, Copyright (c) 2026 Quentin McGaw, MIT License\n"
            + body(networks, version))
    stats_file.write_text(json.dumps(stats, indent=2) + "\n")
    print(f"Published {sum(stats.values())} source addresses as {len(networks)} entries")
    return True


def load_controls():
    addresses = set()
    for page in range(1, CONTROL_PAGES + 1):
        for probe in json.loads(download(CONTROLS.format(page))).get("results", []):
            if address := public_address(probe.get("address_v4") or ""):
                addresses.add(address)
    return sorted(addresses)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=pathlib.Path, required=True, help="folder with the currently published files")
    parser.add_argument("--approve", action="store_true", help="publish despite suspicious changes, after checking them")
    options = parser.parse_args()
    manual = pathlib.Path(__file__).resolve().parent / "manual"
    try:
        additions = parse_manual((manual / "add.txt").read_text(), "add.txt")
        removals = parse_manual((manual / "remove.txt").read_text(), "remove.txt")
        changed = publish(read_providers(download(SOURCE)), additions, removals, load_controls(), options.output,
                          options.approve, datetime.datetime.now(datetime.timezone.utc).date().isoformat())
        print("List updated" if changed else "No changes")
    except (Held, OSError, ValueError, tarfile.TarError) as problem:
        sys.exit(f"Not published, the previous list stays in use: {problem}")


if __name__ == "__main__":
    main()

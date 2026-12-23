# VPN IP list

A free daily-checked list of IP addresses used by commercial VPN services. Built for [LoginCoreX](https://github.com/SyntaxDevTeam/LoginCoreX) and usable anywhere.

| File | Content |
| --- | --- |
| [`vpn-ipv4.txt`](https://raw.githubusercontent.com/SyntaxDevTeam/vpn-ip-list/data/vpn-ipv4.txt) | IPv4 addresses and ranges |
| [`vpn-ipv6.txt`](https://raw.githubusercontent.com/SyntaxDevTeam/vpn-ip-list/data/vpn-ipv6.txt) | IPv6 addresses |

One address or CIDR range per line; `#` starts a comment.

**A missing address is not proof that it is not a VPN.** The list does not cover Tor, public or residential proxies, or private VPNs on rented servers.

## How it is built

1. VPN server addresses come from [gluetun-servers](https://github.com/qdm12/gluetun-servers), refreshed there about once a month.
2. Single addresses are listed. A /24 network with at least three VPN servers is listed whole, because players leave through a neighbouring address.
3. `manual/add.txt` and `manual/remove.txt` are applied. Removal always wins.

No player data and no results from proxycheck.io or similar services are used.

Publishing stops, and the previous list stays, when a source is missing, a provider loses more than half of its addresses, the list changes by more than 30%, or more than 0.5% of about 2800 public home connections ([RIPE Atlas](https://atlas.ripe.net/) probes) would be on it.

## Maintenance

- **Failed run:** read the reason in the Actions log. If the change is real, start *Build and publish list* manually with `approve`. The very first run needs it too.
- **Report:** check the evidence yourself, then add a line such as `203.0.113.0/24 # 2026-12-23 Example VPN, issue 1`.
- **Locally:** `python3 -m unittest discover -s tests`, then `python3 build.py --output published --approve`.

## Po polsku

Darmowa lista adresów komercyjnych VPN-ów, sprawdzana codziennie. Brak adresu na liście nie dowodzi, że to nie VPN. Fałszywe alarmy i brakujące VPN-y zgłoś przez [Issues](https://github.com/SyntaxDevTeam/vpn-ip-list/issues). W LoginCoreX fałszywy alarm wyłączysz od razu przez `ip-intelligence.exceptions.allow`.

## License

MIT. Server data: Copyright (c) 2026 Quentin McGaw, MIT. See [LICENSE](LICENSE).

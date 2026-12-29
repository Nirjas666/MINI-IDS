# Mini IDS

[![Tests](https://github.com/Nirjas666/MINI-IDS/actions/workflows/tests.yml/badge.svg)](https://github.com/Nirjas666/MINI-IDS/actions/workflows/tests.yml)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

A small network intrusion detection system written in Python with [Scapy](https://scapy.net).
It watches live traffic or a saved capture, spots common attacks, and labels each alert
with its [MITRE ATT&CK](https://attack.mitre.org) technique where one applies.

I built it to learn how attacks look at the packet level and how an IDS tells them apart from normal traffic.

![Packets per second in the demo capture, with a label where each attack was detected](docs/demo-traffic.png)

## What it detects

| Attack | How it is detected | MITRE ATT&CK |
|---|---|---|
| Port scan | One source probes 20 or more ports on a host (SYN, FIN, NULL, XMAS and UDP scans) | T1046 |
| SYN flood | One service receives 100 or more SYNs, even from spoofed addresses | T1499.001 |
| ICMP flood | One source sends 50 or more pings to a host | T1498.001 |
| SSH brute force | 5 or more failed logins from one IP within 60 seconds, read from `auth.log` | T1110 |
| Blocklisted IP | Any traffic to or from an address in `feeds/blocklist.txt` | – |
| High traffic | Unusual packet volume from one host or the whole network | – |

Network detectors use a 10-second sliding window. All thresholds are in [`mini_ids/config.py`](mini_ids/config.py).

## Try it

The demo uses a generated capture, so it needs no root access and sends nothing over the network.

```bash
git clone https://github.com/Nirjas666/MINI-IDS.git
cd MINI-IDS
pip install -r requirements.txt
python3 run_ids.py --pcap examples/demo.pcap
```

```text
Reading examples/demo.pcap
2026-01-01 12:00:10 [MEDIUM] Port Scan: 192.168.1.66 probed 20 ports on 192.168.1.10 within 10s [MITRE T1046 Network Service Discovery]
2026-01-01 12:00:25 [HIGH] SYN Flood: 192.168.1.10:80 received 100 SYNs within 10s (latest from 198.51.100.66) [MITRE T1499.001 OS Exhaustion Flood]
2026-01-01 12:00:40 [HIGH] ICMP Flood: 192.168.1.66 sent 50 pings to 192.168.1.10 within 10s [MITRE T1498.001 Direct Network Flood]
2026-01-01 12:00:52 [HIGH] Blocklisted IP: traffic between 192.168.1.20 and 203.0.113.66: 203.0.113.66 is on the blocklist

1319 packets analysed, 4 alerts
```

## Usage

```bash
sudo python3 run_ids.py eth0                          # watch live traffic (Ctrl+C to stop)
python3 run_ids.py --pcap capture.pcap                # analyse a saved capture
python3 run_ids.py --auth-log examples/auth.log       # look for SSH brute force
python3 run_ids.py --list-interfaces                  # find your interface name
```

Live capture needs root on Linux, or Administrator and [Npcap](https://npcap.com) on Windows.
If you installed Scapy in a virtual environment, use `sudo venv/bin/python run_ids.py eth0`.

To test live detection, run these from another machine or VM **that you own**:

```bash
sudo nmap -sS -p1-1000 TARGET_IP            # port scan
sudo hping3 -S --flood -p 80 TARGET_IP      # SYN flood
sudo ping -f -c 1000 TARGET_IP              # ICMP flood
```

Results are saved in `logs/`:

| File | Contents |
|---|---|
| `alerts.log` | Alerts as readable text |
| `alerts.jsonl` | Alerts as JSON, for use in other tools |
| `packets.csv` | One row per packet, used by the [analysis notebook](notebooks/traffic_analysis.ipynb) |

## How it works

```mermaid
flowchart LR
    A[Live traffic or pcap] --> B[Packet parser]
    C[auth.log] --> D[Log parser]
    B --> E[Detection engine]
    D --> E
    E --> F[Alerts with MITRE labels]
    B --> G[packets.csv]
```

Each detector is a small class with one `handle(event)` method, so adding a new attack means adding one class.
The engine passes every event to the detectors and suppresses repeats, so an ongoing attack does not flood the log.

```text
mini_ids/
├── cli.py         command line options
├── events.py      turns raw packets into simple records
├── authlog.py     reads failed logins from auth.log
├── windows.py     sliding-window counters
├── detectors.py   one class per attack
├── engine.py      runs detectors, suppresses repeats
├── mitre.py       MITRE ATT&CK mapping
├── logger.py      terminal, text, JSON and CSV output
└── config.py      thresholds
```

Two design choices that reduce false alarms and missed attacks:

- **Replies are not counted as probes.** A busy server sends to many client ports, which looks like a port scan if you only count ports.
- **SYN floods are counted per target, not per source.** Attackers often spoof a new source address for every packet, so counting by source would miss them.

## Tests

```bash
pip install pytest
pytest
```

The tests cover each detector, the parsers, and full runs on the demo files. GitHub Actions runs them on every pull request.

## Limitations

- Detection is based on fixed thresholds, so slow scans can go unnoticed and busy networks need tuning.
- Python and Scapy cannot keep up with high-speed links. This is a learning project, not a replacement for Snort or Suricata.
- It raises alerts but does not block traffic.

Only monitor and test networks you own or have permission to use.

## License

[MIT](LICENSE)

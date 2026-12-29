"""Command line interface."""

from __future__ import annotations

import argparse
import signal
import sys

from scapy.error import Scapy_Exception
from scapy.interfaces import get_if_list
from scapy.sendrecv import sniff

from . import __version__, authlog, config
from .detectors import BruteForceDetector, load_blocklist, network_detectors
from .engine import DetectionEngine
from .events import parse_packet
from .logger import EventLogger


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mini-ids",
        description="Detect port scans, floods and SSH brute force attacks.",
    )
    source = parser.add_mutually_exclusive_group()
    source.add_argument("interface", nargs="?", help="interface to sniff, e.g. eth0 (needs root)")
    source.add_argument("--pcap", metavar="FILE", help="analyse a saved capture (no root needed)")
    source.add_argument("--auth-log", metavar="FILE", help="look for SSH brute force in an auth.log")
    source.add_argument("--list-interfaces", action="store_true", help="show interfaces and exit")
    parser.add_argument("--blocklist", metavar="FILE", default=config.BLOCKLIST_FILE,
                        help="file with one bad IP per line (default: %(default)s)")
    parser.add_argument("--log-dir", metavar="DIR", default=config.LOG_DIR,
                        help="where to write logs (default: %(default)s)")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def analyse_packets(args: argparse.Namespace, logger: EventLogger) -> DetectionEngine:
    engine = DetectionEngine(network_detectors(load_blocklist(args.blocklist)), logger.alert)

    def on_packet(pkt) -> None:
        event = parse_packet(pkt)
        if event:
            logger.packet(event)
            engine.process(event)

    if args.pcap:
        print(f"Reading {args.pcap}")
        sniff(offline=args.pcap, prn=on_packet, store=False)
    else:
        print(f"Sniffing on {args.interface or 'the default interface'}. Press Ctrl+C to stop.")
        sniff(iface=args.interface, prn=on_packet, store=False)
    return engine


def analyse_auth_log(args: argparse.Namespace, logger: EventLogger) -> DetectionEngine:
    engine = DetectionEngine(
        [BruteForceDetector()], logger.alert, cooldown=config.BRUTE_FORCE_WINDOW
    )
    print(f"Reading {args.auth_log}")
    for failure in authlog.read_failures(args.auth_log):
        engine.process(failure)
    return engine


def print_summary(engine: DetectionEngine, unit: str) -> None:
    print(f"\n{engine.events_seen} {unit} analysed, {engine.alert_counts.total()} alerts")
    for attack, count in engine.alert_counts.most_common():
        print(f"  {attack}: {count}")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.list_interfaces:
        print("\n".join(get_if_list()))
        return 0

    # Treat `kill` like Ctrl+C, so that logs are closed and the summary is shown.
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    try:
        with EventLogger(args.log_dir) as logger:
            if args.auth_log:
                print_summary(analyse_auth_log(args, logger), "failed logins")
            else:
                print_summary(analyse_packets(args, logger), "packets")
    except PermissionError as exc:
        print(f"error: {exc}. Live capture needs root: sudo python3 run_ids.py", file=sys.stderr)
        return 1
    except (OSError, ValueError, Scapy_Exception) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0

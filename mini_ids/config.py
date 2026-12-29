"""Detection thresholds and output paths. Tune these for your own network."""

# Sliding window shared by all network detectors
TIME_WINDOW = 10  # seconds

PORT_SCAN_PORT_COUNT = 20       # distinct ports one source probes on one host
SYN_FLOOD_COUNT = 100           # SYNs received by one host:port
ICMP_FLOOD_COUNT = 50           # echo requests one source sends to one host
HOST_PACKET_COUNT = 10_000      # packets sent by one source
GLOBAL_PKT_RATE_PER_SEC = 5000  # average packets per second across all hosts

# SSH brute force (auth.log analysis)
BRUTE_FORCE_ATTEMPTS = 5        # failed logins from one IP
BRUTE_FORCE_WINDOW = 60         # seconds

# Input and output
BLOCKLIST_FILE = "feeds/blocklist.txt"
LOG_DIR = "logs"

# OFlow — Network Flow / Connection Session Analyzer
# Builds a flow/connection table from live system sources (/proc/net,
# ss / netstat) off the running host, read-only, and maps each socket
# to its owning process (/proc/<pid>/fd → socket:[inode]). Classifies
# flows, applies anomaly heuristics (beaconing, fan-out, rare ports,
# listening exposure), supports baseline + diff, a PCAP-lite tcpdump
# text-statistics mode (no sniffing), offline geo/ASN classification,
# filtering/sorting, a watch mode and TXT/CSV/JSON export. Standard
# library only.

__version__ = "2.0.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"

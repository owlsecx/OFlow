<h1 align="center">🦉 OFlow</h1>

<p align="center"><b>Network Flow / Connection Session Analyzer</b><br/>
/proc/net &amp; ss flow table · process↔socket map · anomaly heuristics · baseline diff · PCAP-lite</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OForensics-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OFlow/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY.** A read-only connection analyzer for hosts you administer.

## 📌 Overview

> 🔓 Fully open source (GNU GPL-3.0) · pure Python standard library · no runtime dependencies.

OFlow builds a flow / connection-session table from the live host — reading
`/proc/net/{tcp,tcp6,udp,udp6}` directly, or parsing `ss` / `netstat` output —
and maps each socket to its owning process by walking `/proc/<pid>/fd` for
`socket:[inode]`. It classifies flows (listening, established, outbound),
applies anomaly heuristics (beaconing, fan-out, rare ports, unexpected
listeners), supports a saved baseline with drift diff, a PCAP-lite mode that
summarises `tcpdump -nn` text or a `.pcap` via tcpdump (no sniffing of its own),
offline geo/ASN address classification, filtering and sorting, a watch mode, and
TXT / CSV / JSON export. It can also re-analyse a saved dump offline (`--file`).

## 💭 Why I built this

`ss -tp` and `netstat` give you a wall of sockets with no sense of what's normal.
I wanted a tool that turns the live connection table into named flows tied to
their processes, flags the suspicious ones (a process beaconing to one host, a
surprise listener, traffic to a rare port), and can diff against a baseline so
"what's new since yesterday" is one command — all read-only, standard library.

## ✨ Features

- **Sources** — `/proc/net` direct, `ss`, `netstat`, or a saved dump (`--file`)
- **Process ↔ socket** map via `/proc/<pid>/fd` → `socket:[inode]`
- **Classification** — listening / established / outbound, service naming
- **Anomaly heuristics** — beaconing, fan-out, rare ports, listening exposure
- **Baseline + diff** with `--fail-on-drift`
- **PCAP-lite** — summarise `tcpdump -nn` text (`--tcpdump-text`) or a `.pcap` (`--pcap`)
- **Offline geo / ASN** address classification
- **Filter / sort**, **watch** mode (repeated snapshots)
- **Exports** — TXT / CSV / JSON / HTML, `--fail-on` CI gate
- Interactive menu-driven TUI and a full non-interactive CLI
- **HTML report** — flows with filter, anomalies, or the comparison with a baseline

## ⚙️ Requirements

- **OS:** Linux (Debian / Owl OS / Ubuntu / Kali / Arch)
- **Python:** 3.8+
- **Dependencies:** Python standard library only (no external pip packages required)

## 📥 Install

```bash
git clone https://github.com/owlsecx/OFlow.git
cd OFlow
pip install .          # installs the `OFlow` command
# or: python3 -m oflow
```

## 🚀 Usage

```bash
OFlow                                    # interactive menu
OFlow --proc                             # flow table from /proc/net
OFlow --ss --procmap                     # via ss, with process mapping
OFlow --anomalies --classify-remotes     # heuristics + geo/ASN
OFlow --baseline save | --diff NAME --fail-on-drift
OFlow --file saved_ss.txt --format ss --json
OFlow --tcpdump-text capture.txt | --pcap capture.pcap
OFlow --watch 5 --iterations 10
OFlow --anomalies -o flows.html           # page with findings and all flows
OFlow --diff -o drift.html                # page with what changed since the baseline
```

## 🗂️ Project layout

A Python package (`oflow/`): `identity_constants`, `colour_design_system`,
`banner`, `ui_primitives`, `config`, `save_clipboard`, `flow_model`,
`procnet_parser`, `process_socket`, `ss_netstat`, `collectors`, `geo_asn`,
`anomaly`, `baseline_diff`, `pcap_lite`, `filter_sort`, `rendering`, `exports`, `html_report`, `htmlkit`,
`interactive_modules`, `settings_help_about`, `interrupt`, `main_menu`,
`cli_non_interactive_mode` and `entry_point`.

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OFlow/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).

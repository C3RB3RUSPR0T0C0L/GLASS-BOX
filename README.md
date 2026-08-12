# GLASSBOX

### Cinematic Purple-Team Telemetry Lab

[![Version](https://img.shields.io/badge/version-0.2.0-00c8d7?style=for-the-badge)](CHANGELOG.md)
[![Python](https://img.shields.io/badge/python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](pyproject.toml)
[![Kali Linux](https://img.shields.io/badge/Kali-Linux-557C94?style=for-the-badge&logo=kalilinux&logoColor=white)](https://www.kali.org/)
[![License](https://img.shields.io/badge/license-MIT-f2c94c?style=for-the-badge)](LICENSE)
[![Scope](https://img.shields.io/badge/scope-authorized_labs_only-f05b5b?style=for-the-badge)](SECURITY.md)

**GLASSBOX is a self-auditing purple-team theater for Kali Linux, Metasploit, Python, and Wazuh.** It opens with a real `msfconsole` prelude, hands control to a cinematic terminal dashboard, performs an 18-event adversary-emulation campaign, and measures SIEM coverage against an independent ground-truth ledger.

**Created by Andrew W. as a cybersecurity student lab project.**

![GLASSBOX final correlation sweep](docs/assets/final-correlation-sweep.png)

> [!IMPORTANT]
> **OpenAI Trusted Access for Cyber is required by the governance model for the full-version, AI-assisted development and advanced authorized-testing workflow.** The local GLASSBOX demonstration does not contact OpenAI and can run without an OpenAI connection. Trusted Access does not replace written authorization, expand scope, or remove the safeguards described in [SECURITY.md](SECURITY.md).

> [!WARNING]
> Run GLASSBOX only on systems you own or are explicitly authorized to test. The project is designed for an isolated, host-only student lab. Do not target public IP addresses, third-party services, school infrastructure, or production systems.

## Contents

- [Why GLASSBOX](#why-glassbox)
- [At a glance](#at-a-glance)
- [How the show works](#how-the-show-works)
- [Quick start](#quick-start)
- [Requirements](#requirements)
- [Installation](#installation)
- [Show controls](#show-controls)
- [Screenshot gallery](#screenshot-gallery)
- [Campaign phases](#campaign-phases)
- [Metasploit integration](#metasploit-integration)
- [Wazuh integration](#wazuh-integration)
- [Live endpoint mode](#live-endpoint-mode)
- [Evidence and reporting](#evidence-and-reporting)
- [Safety model](#safety-model)
- [Troubleshooting](#troubleshooting)
- [Project structure](#project-structure)
- [Documentation](#documentation)
- [Testing](#testing)
- [Trusted Access and authorized use](#trusted-access-and-authorized-use)
- [License](#license)

## Why GLASSBOX

Most security demonstrations show activity without proving exactly what happened, when it happened, or whether the defensive platform detected it. GLASSBOX treats the emulation itself as a measurable experiment.

It answers one research question:

> **How accurately and quickly can a SIEM detect a known sequence of authorized adversary-emulation actions?**

Every campaign action is written to a ground-truth ledger before correlation. The final report joins those events to Wazuh alerts by event ID, calculates coverage and latency, and preserves intentional misses for rule-tuning exercises.

What makes the project distinctive:

- A real Metasploit prelude with a fixed, read-only command sequence
- A full-screen terminal interface designed for live presentation
- Slow typewriter-style command playback and visible state changes
- Four simulated lab systems with standby, probing, verified, detected, and gap states
- MITRE ATT&CK-mapped events and Wazuh rules
- Independent ground truth instead of self-reported “success”
- Two deliberate detection gaps that create an investigation exercise
- Signed private-network telemetry for optional live endpoint mode
- Reversible, allowlisted actions with no arbitrary command channel

## At a glance

| Measure | Default cinematic campaign |
|---|---:|
| Ground-truth events | 18 |
| MITRE ATT&CK techniques | 14 |
| Campaign phases | 7 |
| Simulated host-only systems | 4 |
| Wazuh correlations | 16 |
| Intentional detection gaps | 2 |
| Demonstration event coverage | 88.9% |

The 88.9% result is intentional. GLASSBOX leaves two cleanup events unmatched so the operator can demonstrate gap analysis, rule tuning, and a repeatable before-and-after comparison.

## How the show works

```mermaid
flowchart TD
    A[Real msfconsole prelude] --> B[GLASSBOX show director]
    B --> C[Cinematic command theater]
    C --> D[Ground-truth JSONL ledger]
    C --> E[Four-system target grid]
    D --> F[Wazuh correlation wave]
    F --> G[Coverage and latency report]
```

The presentation sequence is deterministic:

1. GLASSBOX opens the real Metasploit console.
2. A generated resource script slowly runs 12 fixed inventory commands.
3. Metasploit checks its version, database, workspace, private GLASSBOX module, jobs, sessions, hosts, services, and stored vulnerabilities.
4. Metasploit exits cleanly and prints a handoff banner.
5. GLASSBOX enters the terminal's alternate screen and starts mission control.
6. The dashboard types each allowlisted action in real time.
7. Ground-truth events move across the telemetry bus.
8. Wazuh-shaped correlations arrive after visible ingest delays.
9. Warning labels react to execution, staging, heartbeat, loopback-service, and detection-gap events.
10. GLASSBOX seals the evidence package and writes the final coverage report.

## Quick start

From a cloned or downloaded copy of the repository on Kali Linux:

```bash
cd GlassBox
chmod +x scripts/*.sh
./scripts/install_kali.sh
source .venv/bin/activate
glassbox doctor
python -m unittest discover -s tests -v
glassbox show --require-msf --speed 1.35
```

For a rehearsal on a system without Metasploit:

```bash
glassbox show --skip-msf --speed 0.8
```

> [!TIP]
> Use a dark terminal at **140 columns by 50 rows** for the best visual result. A terminal of at least 120 columns by 46 rows is recommended.

## Requirements

| Component | Requirement | Purpose |
|---|---|---|
| Operating system | Kali Linux recommended | Main controller and presentation platform |
| Python | 3.10 or newer | GLASSBOX application and tests |
| Terminal | 120×46 minimum; 140×50 recommended | Full cinematic dashboard |
| Metasploit Framework | Required for `--require-msf` | Real prelude and private module verification |
| PostgreSQL / Metasploit DB | Recommended | Populates `hosts`, `services`, and `vulns` inventory |
| Wazuh | Optional for self-contained show; recommended for live lab | Detection and correlation platform |
| VMware host-only network | Optional for self-contained show; required for multi-VM live mode | Isolated endpoint transport |

The Python package depends on [Rich](https://github.com/Textualize/rich) for terminal rendering. The installer creates a local virtual environment and installs GLASSBOX in editable mode.

## Installation

### 1. Prepare the project

```bash
cd GlassBox
chmod +x scripts/*.sh
```

If using a release archive, extract it first:

```bash
unzip GlassBox-0.2.0.zip
cd GlassBox
```

### 2. Run the Kali installer

```bash
./scripts/install_kali.sh
source .venv/bin/activate
```

The installer:

- Creates `.venv/`
- Upgrades `pip`
- Installs the project in editable mode
- Copies the private Metasploit module to `~/.msf4/modules/post/multi/gather/glassbox_trace.rb`

### 3. Validate the workstation

```bash
glassbox --version
glassbox doctor
glassbox scenarios
python -m unittest discover -s tests -v
```

`glassbox doctor` reports Metasploit, module, Wazuh-agent, terminal-size, Python, and output-directory readiness. Some checks are optional because the self-contained show can run without live Wazuh or Metasploit.

### 4. Optional Metasploit database setup

```bash
sudo msfdb init
sudo msfdb start
msfconsole -q -x "db_status; exit -y"
```

The show can continue when the database is disconnected, but Metasploit's `hosts`, `services`, and `vulns` inventory commands will have no stored data.

## Show controls

### Full Kali presentation

```bash
glassbox show --require-msf --speed 1.35
```

### Slower auditorium pacing

```bash
glassbox show --require-msf --speed 1.75
```

### Rehearsal without Metasploit

```bash
glassbox show --skip-msf --speed 0.8
```

### GLASSBOX dashboard only

```bash
glassbox demo --speed 1.15
```

### Instant rendering for automated checks

```bash
glassbox show --skip-msf --no-animate
```

### Wrapper script

```bash
scripts/run_show.sh --require-msf --speed 1.35
```

The speed value is a timing multiplier. Values greater than `1.0` produce slower, more dramatic pacing; values below `1.0` shorten the presentation.

## Screenshot gallery

### Real Metasploit prelude

The show begins in the actual Metasploit Framework and runs only the fixed preflight inventory sequence.

![Real Metasploit prelude](docs/assets/metasploit-prelude.png)

### Private GLASSBOX module

The module metadata exposes its supported platforms, fixed behavior, authorization options, and safety boundaries.

![Private GLASSBOX Metasploit module](docs/assets/metasploit-module.png)

### Cinematic mission control

The full-screen terminal presents a live command theater, campaign tracker, system-state grid, correlation wave, and telemetry bus.

![GLASSBOX mission control](docs/assets/mission-control.png)

### Evidence package and closing summary

The finale shows matched and missed events before writing the report and returning control to the normal terminal.

![GLASSBOX show summary](docs/assets/show-summary.png)

## Campaign phases

| Phase | Representative actions | Visual behavior |
|---|---|---|
| Pre-flight | Private mesh and UTC clock validation | Target channels come online |
| Discovery | Linux and Windows profiles, user, network, process, directory, and software inventory | Systems move through probing and verified states |
| Execution | Fixed Python marker | High-severity execution warning |
| Collection | Canary creation, hash, and run manifest | Staging alerts and evidence tracking |
| Command and Control | Signed private heartbeat | C2-like warning with HMAC verification label |
| Network | Four fixed loopback service checks | Network warning without external scanning |
| Eradication | Canary and manifest cleanup | Two intentional detection gaps |

Run the following command to display every action the application permits:

```bash
glassbox scenarios
```

No scenario accepts a shell command or arbitrary executable path.

## Metasploit integration

### Cinematic prelude

The real console receives this fixed command sequence:

```text
version
db_status
workspace -a glassbox_show
workspace glassbox_show
reload_all
search type:post name:glassbox
info post/multi/gather/glassbox_trace
sessions -l
jobs -l
hosts
services
vulns
exit -y
```

GLASSBOX generates a timed resource file inside the run's output directory. [`metasploit/cinematic_prelude.rc`](metasploit/cinematic_prelude.rc) is the readable reference version without timing blocks.

The prelude performs no scan, exploit, payload delivery, session interaction, or target discovery. Its commands are compiled into the Python source and cannot be supplied by a user through the show command.

### Private module

The installer places the custom module at:

```text
~/.msf4/modules/post/multi/gather/glassbox_trace.rb
```

Verify it inside `msfconsole`:

```text
reload_all
search type:post name:glassbox
info post/multi/gather/glassbox_trace
```

The trace module is intended only for a separate, already-authorized lab session. Review its options and [`SECURITY.md`](SECURITY.md) before use.

## Wazuh integration

The self-contained show synthesizes Wazuh-shaped alert records so the presentation remains repeatable. A live lab can instead ingest endpoint JSONL and correlate exported Wazuh alerts by `event_id`.

### Linux endpoint

```bash
sudo scripts/prepare_wazuh_log.sh
```

Then merge [`wazuh/ossec-agent-snippet.xml`](wazuh/ossec-agent-snippet.xml) into the endpoint's Wazuh agent configuration.

### Windows endpoint

Merge [`wazuh/ossec-agent-windows-snippet.xml`](wazuh/ossec-agent-windows-snippet.xml) into the Windows agent configuration. The self-contained Windows system shown in cinematic mode is visibly labeled as a simulated fixture.

### Wazuh manager

1. Back up the existing manager configuration.
2. Merge [`wazuh/local_rules.xml`](wazuh/local_rules.xml) into the manager's current local rules.
3. Validate the configuration before restarting Wazuh.
4. Restart the relevant Wazuh services.
5. Filter the dashboard for `rule.groups:glassbox`.

The supplied rules map all 14 cinematic techniques to MITRE ATT&CK identifiers.

## Live endpoint mode

The cinematic show is self-contained. Live mode is optional and must use an owned, isolated, host-only network.

### 1. Start the collector on Kali

```bash
glassbox collector \
  --bind 192.168.56.10 \
  --port 8765 \
  --events .glassbox/collector-events.jsonl
```

The collector prompts for a shared secret of at least 16 characters.

### 2. Run the allowlisted agent on an owned endpoint

```bash
glassbox agent \
  --scenario baseline \
  --controller http://192.168.56.10:8765 \
  --events /var/log/glassbox/events.jsonl \
  --authorize I-AUTHORIZE-THIS-LAB
```

Enter the same shared secret when prompted. The endpoint pushes HMAC-SHA256-signed events to Kali. The collector has no channel for sending commands back to the endpoint.

### 3. Local-only endpoint rehearsal

```bash
glassbox agent \
  --scenario baseline \
  --local-only \
  --events .glassbox/agent-events.jsonl \
  --authorize I-AUTHORIZE-THIS-LAB
```

## Evidence and reporting

Each cinematic run writes an evidence package beneath `.glassbox/show/`:

| Artifact | Purpose |
|---|---|
| `generated-cinematic-prelude.rc` | Exact timed Metasploit resource script used for the run |
| `events.jsonl` | Independent ground-truth event ledger |
| `sample-wazuh-alerts.jsonl` | Wazuh-shaped correlation data for the self-contained show |
| `coverage-report.md` | Event coverage, techniques, systems, gaps, and latency |

To correlate live ground truth with an exported Wazuh alert set:

```bash
glassbox report \
  --events .glassbox/agent-events.jsonl \
  --alerts exported-wazuh-alerts.jsonl \
  --output glassbox-coverage-report.md
```

The resulting report should be interpreted with both event and technique coverage. A high score is less valuable than a repeatable explanation for every match, miss, and ingestion delay.

## Safety model

GLASSBOX remains constrained even in cinematic mode:

- Metasploit prelude commands are fixed and read-only.
- There is no scan, exploit, payload delivery, or session action in the show.
- Endpoint scenarios require the exact phrase `I-AUTHORIZE-THIS-LAB`.
- Collectors accept only private, loopback, or link-local peers.
- Submitted events are authenticated with HMAC-SHA256.
- Scenario actions are allowlisted and never accept shell commands.
- Service checks are limited to four fixed loopback ports.
- Windows activity in the self-contained show is labeled as simulated.
- Temporary canaries and manifests are removed even after transport failure.
- There is no credential access, persistence, privilege escalation, evasion, exploitation, destructive action, or public targeting.

Read the complete [security boundaries](SECURITY.md) before changing any scenario, transport, or Metasploit behavior.

## Troubleshooting

| Symptom | Likely cause | Resolution |
|---|---|---|
| `msfconsole` not found | Metasploit is missing or not on `PATH` | Install Metasploit on Kali or rehearse with `--skip-msf` |
| `Database not connected` | Metasploit PostgreSQL database is not initialized or running | Run `sudo msfdb init`, `sudo msfdb start`, and verify with `db_status` |
| Private module not found | Module was not installed or Metasploit has not reloaded modules | Re-run the installer and use `reload_all` in `msfconsole` |
| Dashboard is clipped | Terminal is too small | Resize to at least 120×46; 140×50 is recommended |
| Terminal display remains altered after interruption | Alternate-screen session ended unexpectedly | Run `reset` |
| Collector rejects endpoint | Address is outside the allowed private ranges, or secrets differ | Use the host-only IPs and enter the same 16+ character secret |
| Wazuh events are missing | Agent log path, permissions, localfile block, or rules are incorrect | Validate paths and configuration, then restart the relevant service |
| Coverage remains at 88.9% | Default cleanup misses are intentional | Investigate and tune rules, then compare a second run |

## Project structure

```text
GlassBox/
├── glassbox/                  # Python application
│   ├── cli.py                 # Command-line interface
│   ├── dashboard.py           # Cinematic mission control
│   ├── scenarios.py           # Fixed and reversible emulation actions
│   ├── show.py                # Metasploit director and handoff
│   ├── transport.py           # Signed private-network event transport
│   └── reporting.py           # Correlation and coverage reporting
├── metasploit/                # Resource scripts and private Ruby module
├── wazuh/                     # Agent snippets and MITRE-mapped rules
├── scripts/                   # Kali installation and show wrappers
├── tests/                     # Safety, transport, scenario, and report tests
├── docs/                      # Lab guide, proposal, runbook, and images
├── SECURITY.md                # Required project boundaries
├── CHANGELOG.md               # Release history
└── pyproject.toml             # Python package definition
```

## Documentation

- [Full Lab Guide](docs/LAB_GUIDE.md)
- [Cinematic Show Runbook](docs/SHOW_RUNBOOK.md)
- [Project Proposal](docs/PROJECT_PROPOSAL.md)
- [Security Boundaries](SECURITY.md)
- [Changelog](CHANGELOG.md)

## Testing

Run the full automated test suite:

```bash
source .venv/bin/activate
python -m unittest discover -s tests -v
```

Run a fast, non-animated presentation check:

```bash
glassbox show --skip-msf --no-animate \
  --output .glassbox/qa-readme
```

Before presenting, run the complete rehearsal sequence in [the show runbook](docs/SHOW_RUNBOOK.md).

## Trusted Access and authorized use

The full-version GLASSBOX project uses **OpenAI Trusted Access for Cyber** as a governance prerequisite for its AI-assisted development and advanced authorized-testing workflow. This requirement documents the operator's approved research context; it does not grant permission to test any system.

- Obtain written authorization for every system and network in scope.
- Keep the demonstration on an isolated host-only network.
- Preserve GLASSBOX's allowlists, private-address validation, signatures, and cleanup behavior.
- Treat any proposed feature that violates [`SECURITY.md`](SECURITY.md) as a mock or visualization instead of implementing it.
- Do not claim the simulated Windows or Wazuh fixtures are live remote systems.

For program details, see the [OpenAI Trusted Access for Cyber overview](https://help.openai.com/en/articles/20001258-openai-daybreak-trusted-access-for-cyber-overview).

## Primary references

- [MITRE ATT&CK Enterprise techniques](https://attack.mitre.org/techniques/enterprise/)
- [Wazuh JSON `localfile` configuration](https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/localfile.html)
- [Wazuh log-file monitoring](https://documentation.wazuh.com/current/user-manual/capabilities/log-data-collection/monitoring-log-files.html)
- [Rapid7: Running private Metasploit modules](https://rapid7.github.io/metasploit-framework/docs/using-metasploit/intermediate/running-private-modules.html)
- [Rapid7: Metasploit resource scripts](https://docs.rapid7.com/metasploit/resource-scripts/)

## License

GLASSBOX is released under the [MIT License](LICENSE).

Copyright © 2026 Andrew W.

---

**GLASSBOX is a transparent defensive demonstration—not a claim of compromise, exploitation, or unrestricted offensive capability.**

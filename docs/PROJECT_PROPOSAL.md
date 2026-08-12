# Project Proposal: GlassBox

## Title

**GlassBox: Measuring SIEM Detection Coverage with a Self-Auditing Metasploit and Python Adversary-Emulation Lab**

## Abstract

Security tools frequently report alerts without showing what portion of an attack sequence remained invisible. GlassBox addresses that problem by generating a known, safe sequence of lab actions and preserving an independent ground-truth record for every step. A Python terminal dashboard visualizes the operation in real time, while Wazuh collects endpoint telemetry and applies MITRE ATT&CK-mapped rules. A correlation engine compares Wazuh alerts with the ground-truth ledger to calculate coverage and alert latency. A custom Metasploit post module provides an additional controlled telemetry source within an existing authorized session. The project is restricted to isolated systems owned by the student and excludes unrestricted execution, credential access, persistence, evasion, and destructive behavior.

## Research question

How completely and how quickly does Wazuh detect a deterministic sequence of authorized endpoint behaviors on Windows and Linux?

## Hypothesis

Wazuh will detect most directly logged GlassBox actions, but visibility will differ by operating system and telemetry source. Adding targeted rules and endpoint logging should improve repeatable detection coverage and reduce mean alert latency.

## Objectives

1. Build a Python simulation agent with fixed reversible actions.
2. Build a visually engaging Kali terminal dashboard.
3. Authenticate telemetry and reject non-lab destinations.
4. Integrate JSON ground truth with Wazuh.
5. Develop a custom Metasploit trace module.
6. Measure coverage, false negatives, and alert latency.
7. Compare results before and after rule tuning.

## Evaluation metrics

| Metric | Definition |
|---|---|
| Event coverage | Detected ground-truth events divided by total events |
| Technique coverage | Detected ATT&CK techniques divided by techniques executed |
| Alert latency | Wazuh alert timestamp minus GlassBox event timestamp |
| False negatives | Ground-truth events without correlated alerts |
| Repeatability | Difference between identical scenario runs |
| Cleanup success | Temporary artifacts removed at scenario completion |

## Demonstration

The presentation begins in the real Metasploit console with a slowly paced, read-only preflight. It then hands control to a cinematic Python mission-control interface containing a live command terminal, seven-phase campaign tracker, four-system simulated target grid, warning overlays, Wazuh correlation wave, and ground-truth event bus. The self-contained campaign performs 18 reversible events representing 14 ATT&CK techniques and deliberately reveals two cleanup-detection gaps. A rule can then be adjusted and the exact deterministic scenario repeated to show measurable improvement.

## Ethical and safety controls

- Written scope and systems owned by the student.
- VMware host-only network and VM snapshots.
- Explicit authorization acknowledgement.
- Private-address enforcement and signed events.
- Fixed actions with automatic cleanup.
- No remote command interface or exploit delivery.
- No real credentials, sensitive data, persistence, evasion, or destructive testing.

## Expected contribution

GlassBox demonstrates why purple-team exercises need ground truth. The project produces reusable lab code, Wazuh detections, documented safety controls, and a repeatable evaluation method suitable for student portfolios and defensive-security teaching.

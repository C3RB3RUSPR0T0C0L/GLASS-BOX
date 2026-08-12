# GlassBox Lab Guide

## 1. Topology

Create a VMware host-only network with no route to the public internet during demonstrations.

| VM | Example address | Role |
|---|---:|---|
| Kali Linux | `192.168.56.10` | GlassBox mission control and Metasploit |
| UbuntuUser | `192.168.56.20` | Linux simulation endpoint with Wazuh agent |
| Windows10 | `192.168.56.30` | Windows simulation endpoint with Wazuh agent |
| Wazuh server | `192.168.56.40` | Manager, indexer, and dashboard |

Before testing, take VM snapshots and confirm each address from the local console. Do not use a bridged adapter for the demonstration.

## 2. Install on Kali

From the GlassBox directory:

```bash
chmod +x scripts/*.sh
./scripts/install_kali.sh
source .venv/bin/activate
glassbox doctor
python -m unittest discover -s tests -v
```

`glassbox doctor` treats Metasploit and the Wazuh agent as optional because the self-contained demo does not require them.

## 3. Rehearse the cinematic demonstration

```bash
glassbox show --skip-msf --speed 0.8
```

Expected result:

- Eighteen verified ground-truth events across seven phases.
- Fourteen MITRE ATT&CK techniques and four simulated lab systems.
- Sixteen synthetic Wazuh correlations.
- Two intentionally missed cleanup events.
- An automatically generated Markdown report.

The missed events give you a reason to discuss detection engineering instead of presenting a perfect but uninformative result. For the complete stage sequence and speaking cues, read `docs/SHOW_RUNBOOK.md`.

For the final Kali presentation, use:

```bash
glassbox show --require-msf --speed 1.35
```

## 4. Configure an endpoint

Install Python 3.10 or newer and GlassBox on an owned Ubuntu or Windows VM. On Ubuntu, prepare the Wazuh-monitored file:

```bash
sudo scripts/prepare_wazuh_log.sh
```

Add the supplied `<localfile>` snippet inside the endpoint's existing `<ossec_config>` element. Do not replace the full configuration. Back it up first and validate the resulting XML.

## 5. Configure Wazuh rules

Merge `wazuh/local_rules.xml` into the manager's existing local rules configuration. The IDs use the custom-rule range beginning at `120100`.

Test an event with the Wazuh log-testing utility before restarting the manager. Example event:

```json
{"program":"glassbox","timestamp":"2026-08-09T12:00:00.000+00:00","run_id":"00000000-0000-4000-8000-000000000000","event_id":"00000000-0000-4000-8000-000000000001","source":"UbuntuUser","platform":"linux","technique_id":"T1082","technique":"System Information Discovery","action":"system_profile","outcome":"success","detail":"Ubuntu lab endpoint","artifact":"","ground_truth":true}
```

After validation, restart the Wazuh manager and endpoint agent according to your installation method.

## 6. Start a live GlassBox run

On Kali:

```bash
glassbox collector --bind 192.168.56.10
```

On the endpoint:

```bash
glassbox agent \
  --scenario baseline \
  --controller http://192.168.56.10:8765 \
  --events /var/log/glassbox/events.jsonl \
  --authorize I-AUTHORIZE-THIS-LAB
```

Type the same 16-character-or-longer secret at both prompts. The endpoint pushes events to Kali; Kali cannot send actions back.

## 7. Run the Metasploit trace

The trace module requires an already-open, explicitly authorized session. It does not create the session.

```text
msfconsole
reload_all
use post/multi/gather/glassbox_trace
show options
set SESSION 1
set CONFIRM I-AUTHORIZE-THIS-LAB
run
```

The module refuses a public session address and runs only its hard-coded telemetry sequence.

## 8. Analyze and report

In Wazuh, filter on `rule.groups:glassbox` and export the relevant alerts as JSON Lines. Then run:

```bash
glassbox report \
  --events /var/log/glassbox/events.jsonl \
  --alerts exported-wazuh-alerts.jsonl \
  --output coverage-report.md
```

Record the coverage rate, mean alert latency, missed techniques, and changes made to the Wazuh rules. Repeat the same scenario after tuning so the before/after comparison remains valid.

## 9. Clean shutdown

Press `Ctrl+C` once in mission control. GlassBox shuts down its collector cleanly. Confirm the temporary run directory has been removed and revert endpoint snapshots if the lab will be reused.

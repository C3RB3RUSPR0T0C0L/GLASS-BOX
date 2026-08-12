# GlassBox Cinematic Show Runbook

## Recommended stage setup

- Kali Linux with Metasploit installed and visible on `PATH`.
- A dark terminal theme at 140 columns by 50 rows or larger.
- Terminal font large enough for the back of the room.
- Full-screen terminal with desktop notifications disabled.
- VMware host-only lab configured before the presentation.
- A fresh `.glassbox/show` output directory is optional; each run uses a unique run ID.

## Pre-show check

Run this at least once before presenting:

```bash
source .venv/bin/activate
glassbox doctor
python -m unittest discover -s tests -v
glassbox show --skip-msf --speed 0.3
```

Then confirm the real Metasploit prelude loads:

```bash
msfconsole -r metasploit/cinematic_prelude.rc
```

## Recommended show command

```bash
glassbox show --require-msf --speed 1.35
```

Use `1.75` for slower auditorium pacing or `0.8` for a shorter classroom demonstration.

## Speaking cues

### Metasploit prelude

“The show begins inside the real Metasploit Framework. These are read-only inventory checks: framework version, database state, the private GlassBox module, and current lab records. No exploit or scan is being launched.”

### Handoff

“Metasploit has completed its preflight. GlassBox now takes over as the ground-truth and correlation director.”

### Target grid

“The four systems are a clearly labeled simulation of my host-only VMware topology. Each target changes state as an emulation step and its corresponding detection move through the pipeline.”

### Live terminal

“Every command shown here is from a fixed allowlist. The user cannot inject a shell command. GlassBox records the action before asking whether Wazuh detected it.”

### High-severity warning

“The warning is not claiming a real compromise. It shows where execution, staging, or C2-like telemetry should become high priority for a defender.”

### Detection gaps

“The cleanup actions deliberately remain unmatched. A useful purple-team system should reveal misses, not manufacture a perfect score.”

### Finale

“The final report joins each ground-truth event to its Wazuh rule and measures coverage and latency. I can repeat the same campaign after tuning a rule and compare the results.”

## If Metasploit is unavailable

```bash
glassbox show --skip-msf --speed 1.0
```

GlassBox will replay a visibly labeled rehearsal prelude. Do not present rehearsal output as a real Metasploit execution.

## Recovery

- `Ctrl+C` stops the current foreground program.
- The Python scenario cleanup runs from a `finally` block after a transport failure.
- If the terminal display is interrupted, run `reset` to restore the terminal.
- Review the run output beneath `.glassbox/show/`.


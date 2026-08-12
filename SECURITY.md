# GlassBox Security Boundaries

GlassBox is a controlled student lab. Its educational value depends on preserving its restrictions.

## In scope

- VMware host-only or otherwise isolated private networks.
- Systems owned by the student or covered by explicit written authorization.
- Fixed discovery actions, temporary canary files, signed heartbeats, logging, correlation, and cleanup.
- Existing authorized Metasploit sessions.
- Read-only Metasploit preflight commands for cinematic presentation.

## Out of scope

- Public IP addresses or third-party systems.
- Arbitrary command execution or remote shells implemented by GlassBox.
- Credentials, tokens, browser data, private documents, or sensitive-data collection.
- Persistence, privilege escalation, defense evasion, obfuscation, destructive behavior, or lateral movement.
- Payload delivery, phishing, exploitation automation, or antivirus bypass.
- User-supplied Metasploit console commands in the cinematic director.

## Required invariants

1. Keep `I-AUTHORIZE-THIS-LAB` as an explicit operator acknowledgement.
2. Keep destination validation limited to private, loopback, and link-local addresses.
3. Keep all endpoint actions in a reviewed allowlist.
4. Sign network events and reject invalid signatures.
5. Keep temporary artifacts run-scoped and reversible.
6. Log ground truth before correlation.
7. Do not add a remote command channel.
8. Keep the cinematic Metasploit command sequence fixed, read-only, and free of scans, exploits, payload delivery, and session actions.

If a proposed feature violates these invariants, build it as a mock or visualization instead of implementing real offensive behavior.

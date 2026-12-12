# Investigation Playbook — Rule 100220 (Sysmon Network Connection)

**Alert**: Windows Sysmon: Network connection detected (EventID 3)
**Rule ID**: 100220
**Level**: 3
**MITRE**: T1071 — Application Layer Protocol (Command and Control)

## Initial Triage (Tier 1 SOC Analyst)

### Step 1: Validate Alert Context

- [ ] Check `data.Image` — which process initiated the connection?
- [ ] Check `data.DestinationIp` and `data.DestinationPort` — external or internal?
- [ ] Check `data.Protocol` — TCP or UDP?
- [ ] Check `data.Initiated` — was this an outbound or inbound connection?

### Step 2: Gather Evidence

```powershell
# On the Windows agent, check Sysmon operational log
Get-WinEvent -FilterHashtable @{
    LogName = 'Microsoft-Windows-Sysmon/Operational'
    ID = 3
} | Where-Object { $_.TimeCreated -gt (Get-Date).AddHours(-1) } | Select-Object TimeCreated, Id, Message
```

### Step 3: Assess Impact

- **Browser to HTTPS destination**: Likely legitimate, close alert.
- **Unknown process to external IP on unusual port**: **ESCALATE** — potential C2.
- **PowerShell/cmd.exe to internal SMB/RDP/WinRM**: **ESCALATE** — potential lateral movement.

### Step 4: Containment (if needed)

- Block destination IP at firewall if malicious.
- Isolate affected host if C2 behavior confirmed.
- Collect process memory and network captures for analysis.

## Escalation Criteria

Escalate to Tier 2 if ANY of the following:

- Connection to known-bad IP or domain
- Non-browser process initiating outbound connections
- Connection on unusual port (e.g., 4444, 8080, 1337)
- Multiple connections from same host to multiple external IPs

## Example Incident Note

```
**Alert**: Sysmon network connection (Rule 100220)
**Time**: 2026-12-12 14:50:00 EST
**Affected Host**: WIN-WS-001
**Process**: powershell.exe
**Destination**: 203.0.113.45:4444
**Protocol**: TCP
**Assessment**: High risk — potential C2 callback
**Action Taken**: IP blocked at firewall, host isolated
**Escalation**: Yes — Tier 2
```
# T1110.001 - SSH Brute-Force Detection

## Overview

**ATT&CK Technique**: [T1110.001 - Brute Force: Password Guessing](https://attack.mitre.org/techniques/T1110/001/)  
**Severity**: High (Level 12)  
**Detection Method**: Correlation rule (5 failed SSH auth attempts from same source IP within 120 seconds)

## Description

Detects SSH brute-force attacks by correlating multiple failed authentication attempts from the same source IP address. This is a common initial access technique where attackers attempt to guess valid credentials through automated password spraying or dictionary attacks.

## Rule Logic

### Wazuh Rule XML

```xml
<!-- Linux: SSH brute force correlation: 5 auth failures from same srcip in 2 minutes -->
<rule id="100200" level="12" frequency="5" timeframe="120">
  <if_matched_sid>5760</if_matched_sid>
  <same_source_ip />
  <description>Linux: SSH brute-force suspected: 5 authentication failures from same source IP in 2 minutes</description>
  <mitre>
    <id>T1110.001</id>
  </mitre>
  <group>linux,authentication_failed,ssh_bruteforce,attack</group>
</rule>
```

### Rule Breakdown

| Component        | Value | Explanation                                                        |
| ---------------- | ----- | ------------------------------------------------------------------ |
| `if_matched_sid` | 5760  | Parent rule: Wazuh's built-in SSH authentication failure detection |
| `frequency`      | 5     | Trigger after 5 occurrences                                        |
| `timeframe`      | 120   | Within 120 seconds (2 minutes)                                     |
| `same_source_ip` | -     | Correlation: all 5 failures must come from the same IP             |
| `level`          | 12    | High severity (10=high, 12=high+actionable)                        |

## Data Sources

### Primary Log Source

- **File**: `/var/log/auth.log` (Ubuntu/Debian)
- **Log Format**: Syslog
- **Agent Configuration** (`/var/ossec/etc/ossec.conf`):
  ```xml
  <localfile>
    <location>/var/log/auth.log</location>
    <log_format>syslog</log_format>
  </localfile>
  ```

### Example Raw Log Entry

```
Jan 18 17:21:16 doney-VirtualBox sshd[9096]: Failed password for labuser from 10.219.91.159 port 48986 ssh2
```

### Parent Rule (SID 5760)

Wazuh's built-in rule that detects individual SSH authentication failures:

- Decodes `sshd` logs
- Matches pattern: `Failed password`
- Extracts: source IP, username, port

## Testing Methodology

### Generate Test Events

**From attacker machine (e.g., Kali Linux)**:

```bash
# Attempt SSH login with wrong password 5+ times
ssh labuser@10.219.91.238

# Enter incorrect password when prompted (repeat 5 times within 2 minutes)
```

**Expected behavior**:

- Each failed attempt generates a Wazuh alert (rule 5760, level 5)
- After the 5th failure within 120 seconds, rule 100200 fires (level 12)

### Validation Steps

1. **Check alerts in OpenSearch Dashboards**:
   - Filter: `rule.id:100200 AND agent.name:"Ubuntu_Agent"`
   - Verify fields: `data.srcip`, `data.dstuser`, timestamp correlation

2. **Verify rule syntax** (on Wazuh Manager):

   ```bash
   sudo /var/ossec/bin/wazuh-analysisd -t
   ```

3. **Search for alert in logs**:
   ```bash
   sudo grep "100200" /var/ossec/logs/alerts/alerts.json
   ```

### Test Results

**Alert Count**: 6 alerts observed during testing  
**True Positives**: 100% (all alerts were legitimate brute-force simulation)  
**False Positives**: None observed  
**Alert Example**:

```json
{
  "rule": {
    "id": "100200",
    "description": "Linux: SSH brute-force suspected: 5 authentication failures from same source IP in 2 minutes",
    "level": 12,
    "mitre": {
      "id": ["T1110.001"],
      "technique": ["Brute Force: Password Guessing"]
    }
  },
  "data": {
    "srcip": "10.219.91.159",
    "dstuser": "labuser",
    "srcport": "48952"
  },
  "agent": {
    "name": "Ubuntu_Agent",
    "ip": "10.219.91.187"
  }
}
```

## Screenshots

![SSH Brute-Force Alert](./screenshots/alert-overview.png)
_OpenSearch Dashboards showing 6 brute-force alerts detected_

![Alert Details](./screenshots/alert-details.png)
_Detailed view showing source IP correlation and failed attempt count_

## Investigation Playbook

### Initial Triage (Tier 1 SOC Analyst)

**Alert received**: Rule 100200 - SSH brute-force suspected

**Step 1: Validate Alert Context**

- [ ] Check `data.srcip` - is this a known internal IP or external?
- [ ] Check `data.dstuser` - is this a valid service account or user?
- [ ] Review timestamp - does this align with legitimate access patterns?

**Step 2: Gather Evidence**

```bash
# On Ubuntu agent, check auth.log for full context
sudo grep "Failed password" /var/log/auth.log | grep <SOURCE_IP>

# Check if any successful logins occurred afterward
sudo grep "Accepted password" /var/log/auth.log | grep <SOURCE_IP>
```

**Step 3: Assess Impact**

- **No successful login**: Likely blocked brute-force, low immediate impact
- **Successful login after failures**: **ESCALATE IMMEDIATELY** - potential compromise

**Step 4: Containment (if needed)**

- Block source IP at firewall:
  ```bash
  sudo ufw deny from <SOURCE_IP>
  ```
- Force logout if user session exists:
  ```bash
  sudo pkill -u <USERNAME>
  ```

### Escalation Criteria

Escalate to Tier 2 if ANY of the following:

- ✅ Successful login detected from brute-force source IP
- ✅ Multiple user accounts targeted (indicates lateral movement attempt)
- ✅ Source IP is external and targeting production systems
- ✅ Brute-force attempts exceed 20+ failures (indicates automated attack)

### Example Incident Note

```
**Alert**: SSH brute-force suspected (Rule 100200)
**Time**: 2026-01-18 12:21:21 UTC
**Affected Host**: Ubuntu_Agent (10.219.91.187)
**Source IP**: 10.219.91.159
**Target User**: labuser
**Observations**:
- 5 failed SSH authentication attempts in 2 minutes
- No successful login detected from this IP
- Source IP is internal (10.219.x.x range)
**Assessment**: Low risk - appears to be misconfigured automation or user error
**Action Taken**: Monitored, no blocking required. Notified user for password reset reminder.
**Escalation**: No
```

## Tuning & False Positives

### Known False Positive Scenarios

1. **Legitimate users forgetting passwords**
   - **Indicator**: Single source IP, single target user, low frequency
   - **Mitigation**: Adjust threshold to 8-10 attempts or extend timeframe to 5 minutes

2. **Automated scripts with expired credentials**
   - **Indicator**: Consistent source IP, service account usernames
   - **Mitigation**: Whitelist known automation IPs (use `<srcip>` exclusion)

3. **VPN/NAT gateways aggregating multiple users**
   - **Indicator**: Corporate VPN IP showing multiple usernames
   - **Mitigation**: Create exception for known VPN gateway IPs

### Tuning Recommendations

**Conservative (fewer FPs, may miss slow attacks)**:

```xml
<rule id="100200" level="12" frequency="8" timeframe="300">
```

**Aggressive (catches more attacks, higher FP rate)**:

```xml
<rule id="100200" level="12" frequency="3" timeframe="60">
```

**Current configuration**: Balanced approach (5 failures in 120s)

## References

- [MITRE ATT&CK T1110.001](https://attack.mitre.org/techniques/T1110/001/)
- [Wazuh SSH Authentication Monitoring](https://documentation.wazuh.com/current/learning-wazuh/detect-ssh-brute-force.html)
- [Wazuh Rule Correlation](https://documentation.wazuh.com/current/user-manual/ruleset/rules/rules-correlation.html)

---

**Author**: Doney Biju John  
**Created**: January 2026  
**Last Updated**: January 2026

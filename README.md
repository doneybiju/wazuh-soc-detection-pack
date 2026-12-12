# Wazuh SOC Detection Pack

A collection of custom detection rules and playbooks for Wazuh SIEM, covering common ATT&CK techniques observed in real-world SOC operations. Each detection includes rule logic, testing methodology, example telemetry, and tuning guidance.

## 🎯 Project Goals

- Demonstrate end-to-end detection engineering: telemetry generation → rule creation → validation → documentation
- Map detections to MITRE ATT&CK framework
- Provide clear playbooks for SOC Tier 1 analysts to triage alerts
- Show practical experience with Wazuh SIEM, Windows Security logs, Sysmon, and Linux auth logs

## 🏗️ Lab Environment

- **Wazuh Manager**: Kali Linux (v4.x)
- **Agents**:
  - Windows 11 with Sysmon (monitoring account changes, network connections, process creation)
  - Ubuntu 22.04 (monitoring SSH authentication, sudo usage)
- **OpenSearch Dashboards**: For alert visualization and analysis

## 📋 Detection Coverage

| Rule | Detection                                                            | ATT&CK Technique                  | Severity     | Data Source                    | Playbook                                               |
|------|----------------------------------------------------------------------|-----------------------------------|--------------|--------------------------------|--------------------------------------------------------|
| 100001 | [mshta Execution](./detections/T1218.005-mshta-execution/)          | T1218.005 - Signed Binary Proxy Execution: Mshta | High (10)   | Sysmon EventID 1               | [playbook.md](./detections/T1218.005-mshta-execution/playbook.md) |
| 100200 | [SSH Brute-Force](./detections/T1110.001-ssh-bruteforce/)            | T1110.001 - Brute Force: Password Guessing | High (12)   | Linux auth.log                 | [playbook.md](./detections/T1110.001-ssh-bruteforce/playbook.md) |
| 100210 | [Account Creation (4720)](./detections/T1098-account-creation/)     | T1098 - Account Manipulation      | High (10)   | Windows Security Event 4720    | [playbook.md](./detections/T1098-account-creation/playbook.md) |
| 100211 | [User Added to Administrators (4732)](./detections/T1098-admin-group-add/) | T1098 - Account Manipulation | Critical (12) | Windows Security Event 4732   | [playbook.md](./detections/T1098-admin-group-add/playbook.md) |
| 100212 | [Account Enabled (4722)](./detections/T1098-account-enabled/)       | T1098 - Account Manipulation      | Medium (8)  | Windows Security Event 4722    | [playbook.md](./detections/T1098-account-enabled/playbook.md) |
| 100213 | [Admin Group Removal (4733)](./detections/T1098-account-manipulation/) | T1098 - Account Manipulation | High (10)   | Windows Security Event 4733    | [playbook.md](./detections/T1098-account-manipulation/playbook.md) |
| 100220 | [Sysmon Network Connection (EventID 3)](./detections/T1071-network-connection-sysmon-event3/) | T1071 - Application Layer Protocol | Low (3) | Sysmon EventID 3 | [playbook.md](./detections/T1071-network-connection-sysmon-event3/playbook.md) |

## 🚀 Quick Start

### Prerequisites

- Wazuh Manager (4.x+)
- Windows agent with Sysmon configured
- Linux agent with auth.log monitoring enabled

### Installation

1. **Clone this repository**:

   ```bash
   git clone https://github.com/doneybiju/wazuh-soc-detection-pack.git
   cd wazuh-soc-detection-pack
   ```

2. **Deploy custom rules**:

   ```bash
   # On Wazuh Manager
   sudo cp rules/local_rules.xml /var/ossec/etc/rules/
   sudo systemctl restart wazuh-manager
   ```

3. **Verify rules loaded**:
   ```bash
   sudo /var/ossec/bin/wazuh-analysisd -t
   ```

## 📚 Repository Structure

```
wazuh-soc-detection-pack/
├── README.md                          # This file
├── rules/
│   └── local_rules.xml                # All custom Wazuh rules
├── detections/
│   ├── T1110.001-ssh-bruteforce/      # SSH brute-force detection
│   ├── T1098-account-creation/        # Windows account creation
│   ├── T1098-admin-group-add/         # Admin privilege escalation
│   └── ...
├── playbooks/
│   ├── ssh-bruteforce-triage.md       # Investigation playbook
│   ├── account-creation-triage.md     # Account change playbook
│   └── ...
└── docs/
    ├── lab-setup.md                   # Lab configuration details
    └── testing-methodology.md         # How detections were validated
```

## 🔍 Detection Details

Each detection folder contains:

- **README.md**: Rule logic, data sources, testing steps
- **rule.xml**: Wazuh rule definition
- **test-commands.txt**: Commands to generate test events
- **screenshots/**: Alert examples from OpenSearch Dashboards
- **tuning-notes.md**: False positive handling and optimization tips

## 🎓 Skills Demonstrated

- **Detection Engineering**: Custom Wazuh rule creation with correlation logic
- **MITRE ATT&CK Mapping**: Understanding adversary tactics and techniques
- **Log Analysis**: Windows Security events, Sysmon, Linux syslog
- **SIEM Operations**: Alert triage, investigation workflows, escalation criteria
- **Documentation**: Clear, actionable playbooks for SOC analysts

## 📖 Related Projects

- [Google Workspace Access Governance Automation](https://github.com/doneybiju/google-workspace-access-automation)
- [Security Compliance Scanner](https://github.com/doneybiju/compliance-scanner)

## 📧 Contact

**Doney Biju John**  
Junior SOC Analyst | Detection Engineering  
📧 doneybiju@gmail.com  
🔗 [LinkedIn](https://linkedin.com/in/doney-biju-203642203)  
💼 [Portfolio](https://silly-unicorn-864f53.netlify.app/)

---

_This project demonstrates practical SOC analyst skills including alert triage, incident investigation, and detection rule development. Available for EU-wide opportunities, including relocation to Sofia for 24/7 SOC operations._

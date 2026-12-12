# Test Fixtures for Rule 100001 (mshta execution, T1218.005)

## Files

- `test-events.json` — Pretty-printed JSON array of sample events with `expected_rule_id` and `expected_level`.
- `test-events.ndjson` — Same events, one single-line JSON object per line (NDJSON format), easier to pipe and process programmatically.

## How to Use with wazuh-logtest

`wazuh-logtest` reads **raw log lines from stdin**, not structured JSON. The JSON/NDJSON fixtures are reference representations of the decoded event fields that Rule 100001 matches on:

| Field | Value |
|-------|-------|
| Provider Name | `Microsoft-Windows-Sysmon` |
| Event ID | `1` (Process Create) |
| Image | `(?i)mshta\.exe` |

### Option 1: Pipe raw Sysmon EventID 1 log lines

```bash
cat /path/to/raw-sysmon-event1.log | sudo /var/ossec/bin/wazuh-logtest
```

Expected output: Rule 100001 fires at level 10 when `mshta.exe` appears in the Image field.

### Option 2: Convert NDJSON to raw log lines

If you have raw Sysmon Eventchannel XML exports, pipe those directly:

```bash
cat sysmon-eventchannel.xml | sudo /var/ossec/bin/wazuh-logtest
```

### Option 3: Debug mode

```bash
sudo /var/ossec/bin/wazuh-logtest -d
```
Then paste raw log lines interactively.

## Expected Results

| Test Case | Expected Rule | Expected Level |
|-----------|--------------|----------------|
| `C:\Users\jdoe\AppData\Local\Temp\mshta.exe` (temp dir) | 100001 | 10 |
| `C:\Windows\System32\mshta.exe` (System32, legitimate) | — | — (no match) |

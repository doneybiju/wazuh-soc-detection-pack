# Test Fixtures for Rule 100213 (Admin Group Removal, T1098)

## Files

- `test-events.json` — Pretty-printed JSON array of sample events with `expected_rule_id` and `expected_level`.
- `test-events.ndjson` — Same events, one single-line JSON object per line (NDJSON format).

## How to Use with wazuh-logtest

`wazuh-logtest` reads **raw log lines from stdin**, not structured JSON. The JSON/NDJSON fixtures are reference representations of the decoded event fields that Rule 100213 matches on:

| Field | Value |
|-------|-------|
| Channel | `Security` |
| Event ID | `4733` |
| targetSid | `S-1-5-32-544` (Local Administrators) |

### Option 1: Pipe raw Windows Security EventID 4733 log lines

```bash
cat /path/to/raw-security-4733.log | sudo /var/ossec/bin/wazuh-logtest
```

Expected output: Rule 100213 fires at level 10 when EventID 4733 targets S-1-5-32-544.

## Expected Results

| Test Case | Expected Rule | Expected Level |
|-----------|--------------|----------------|
| EventID 4733, GroupSid S-1-5-32-544 | 100213 | 10 |

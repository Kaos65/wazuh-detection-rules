# 100100: SSH brute force against real accounts

| | |
|---|---|
| Level | 10 |
| MITRE ATT&CK | [T1110.001 Brute Force: Password Guessing](https://attack.mitre.org/techniques/T1110/001/) |
| Log source | Linux `sshd` (`/var/log/auth.log`) via the Wazuh agent |
| Automated test | ✅ Pass (Wazuh 4.14.10 test container, 2026-11-22), see [test results](../../docs/test-results.md) |
| My lab | ⚠️ TODO: not yet tested |

## What it detects
One IP address failing to log in over SSH to **real** accounts 5 times within 60 seconds. That's someone guessing passwords, by hand or with a tool like Hydra.

## How it works
- Every failed SSH password for a real user matches built-in rule **5760**.
- `<if_matched_sid>5760</if_matched_sid>` + `frequency="5"` + `timeframe="60"` means: fire when 5760 has matched 5 times in 60 seconds.
- `<same_srcip />` means all 5 must come from the **same** source IP.
- `ignore="120"` stops this rule firing again for 2 minutes, so one attack doesn't create 50 alerts.

## Why these thresholds
- **Built-in rule 5763** needs 8 failures in 120 seconds. I wanted to catch attacks earlier, and a real user rarely gets their password wrong 5 times in one minute.
- **Level 10** = "high importance" in Wazuh's scale. It's an active attack, but a failed one so far. Rule 100101 raises it if a login then succeeds.
- These are **starting values**, not yet tuned against real traffic. In a real network I would check a week of data for how often legitimate users hit this before going live.

## Design note (found by testing)
My first version used `<if_matched_group>authentication_failed</if_matched_group>` to also count failures for non-existent users (rule 5710). Testing showed that `if_matched_group` correlation never fired in Wazuh 4.14.10, not even Wazuh's own rule 40111. So this rule counts real accounts only. Guessing non-existent usernames is still covered by built-in rule **5712** (8 in 120 s).

## How to test
**With wazuh-logtest:** run `sudo /var/ossec/bin/wazuh-logtest` on the manager, then paste the 5 lines from [`sample.log`](sample.log) one at a time. Lines 1–4 should show rule `5760`; line 5 should show **`id: '100100'`**.

**Automated:** `sudo python3 tools/test_rules.py` (see [docs/testing.md](../../docs/testing.md)).

**Live in the lab:** from another lab VM, run `ssh lab.user1@<ubuntu-vm-ip>` and type a wrong password 5 times within a minute (reconnect when it disconnects you). Check the Wazuh dashboard for rule 100100.

Screenshot: TODO (add from my lab)

## Known false positives
- A user with a saved, out-of-date password in a script or tool (e.g. an old password in WinSCP/FileZilla) that retries automatically.
- Several users behind one NAT IP (e.g. an office) all mistyping passwords at the same time. Unlikely at 5 in 60 s.
- Vulnerability scanners that test SSH logins, so whitelist the scanner IP by adding a child rule with level 0.

## Triage (first steps for an analyst)
1. Is the source IP internal or external? Is it a known scanner or admin jump host?
2. Did any login from that IP **succeed** afterwards? (rule 100101 / 5715)
3. Which accounts were targeted? `root` or service accounts are higher risk.
4. If external and unexpected: block the IP at pfSense and check whether SSH should be exposed at all.

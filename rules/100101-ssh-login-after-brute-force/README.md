# 100101: SSH login succeeded after a brute force

| | |
|---|---|
| Level | 13 |
| MITRE ATT&CK | [T1110.001 Brute Force: Password Guessing](https://attack.mitre.org/techniques/T1110/001/), [T1078 Valid Accounts](https://attack.mitre.org/techniques/T1078/) |
| Log source | Linux `sshd` (`/var/log/auth.log`) via the Wazuh agent |
| Automated test | ✅ Pass (Wazuh 4.14.10 test container, 2026-11-22), see [test results](../../docs/test-results.md) |
| My lab | ⚠️ TODO: not yet tested |

## What it detects
A **successful** SSH login from an IP that triggered the brute-force rule (100100) in the last 10 minutes. The attacker probably guessed the password. This is the alert that matters most in this repo.

## How it works
- `<if_sid>5715,40112</if_sid>`: the current event must be an SSH login success (built-in 5715). 40112 is also listed because that built-in rule ("failures followed by a success") can match the same event first and would otherwise hide this rule.
- `<if_matched_sid>100100</if_matched_sid>` + `timeframe="600"`: rule 100100 must have fired in the last 600 seconds...
- `<same_srcip />`: ...for the **same** source IP.

## Why these thresholds
- **10 minutes**: password-guessing tools log in right after finding the password, so a short window keeps false positives low. Slow, manual attackers could take longer, so this is a trade-off.
- **Level 13**: a likely compromised account needs immediate attention, higher than the failed attack (10).

## Known limitation (found by testing)
In the real pipeline test, when the success arrived **0.3 seconds** after the last failure, Wazuh processed the success first (it analyses events on several threads), so this rule did not fire. With a 3-second gap it fired correctly. An automated tool that logs in instantly could be missed. See [test results](../../docs/test-results.md), section 2.

## How to test
**With wazuh-logtest:** paste the 6 lines of [`sample.log`](sample.log) one by one in the **same** session. Line 5 shows `100100`, line 6 shows **`id: '100101'`**.

**Live in the lab:** do the 100100 live test, wait a few seconds, then log in with the correct password from the same VM.

Screenshot: TODO (add from my lab)

## Known false positives
- A real user who mistyped their password 5 times quickly, then got it right. Check with the user.
- Shared NAT IP: an attacker and a legitimate user behind the same IP.

## Triage (first steps for an analyst)
1. Treat as a possible compromise until proven otherwise. Contact the account owner: was it them?
2. Check what the session did: `last`, `/var/log/auth.log`, commands run (`~/.bash_history`), new users, new SSH keys in `~/.ssh/authorized_keys`, cron jobs.
3. If not legitimate: disable the account, kill the session, reset the password, block the IP, and escalate.

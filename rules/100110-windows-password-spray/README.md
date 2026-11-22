# 100110: Windows password spray

| | |
|---|---|
| Level | 10 |
| MITRE ATT&CK | [T1110.003 Brute Force: Password Spraying](https://attack.mitre.org/techniques/T1110/003/) |
| Log source | Windows Security log, event **4625** (failed logon), from the domain controller |
| Automated test | ✅ Pass (Wazuh 4.14.10 test container, Windows test mode, 2026-11-22), see [test results](../../docs/test-results.md) |
| My lab | ⚠️ TODO: not yet tested |

## What it detects
One source IP failing to log on as **5 different accounts** within 2 minutes.
- **Brute force** = many passwords against **one** account → triggers account lockout.
- **Password spray** = one common password (e.g. `Summer2026!`) against **many** accounts → stays under the lockout limit. Built-in rules that count failures per IP don't tell the two apart.

## How it works
- Built-in rule **60122** matches each 4625 "unknown user or bad password".
- `<if_matched_sid>60122</if_matched_sid>` + `frequency="5"` + `timeframe="120"`: 5 matches in 2 minutes.
- `<same_field>win.eventdata.ipAddress</same_field>`: all from the same IP.
- `<different_field>win.eventdata.targetUserName</different_field>`: each failure must be for a **different** username. This is what makes it a spray detector.

## Why these thresholds
- **5 different accounts**: one person mistyping their own password never hits this, because it's always the same username. 5 different usernames from one IP in 2 minutes is unusual.
- **2 minutes**: catches automated sprays. A slow attacker (one attempt every 10 minutes) would get past it; catching that needs a longer window and more data. These are **starting values**, not tuned.
- **Level 10**: active credential attack.

## How to test
**Automated:** `python3 tools/test_rules.py --docker <container>`. Windows samples only run in Wazuh's test mode; see [docs/testing.md](../../docs/testing.md#why-windows-samples-need-test-mode). [`sample.log`](sample.log) has 5 failures for `lab.user1`–`lab.user5` from `203.0.113.60` (fires on the 5th). [`benign.log`](benign.log) has 5 failures for **one** user (must not fire).

**Live in the lab:** from a lab Linux VM, try a wrong password against 5 different lab accounts over SMB:
```bash
for u in lab.user1 lab.user2 lab.user3 lab.user4 lab.user5; do smbclient -L //<dc-ip> -U "LAB\\$u%WrongPass1"; done
```
Requires failure auditing for logons on the DC ("Audit Logon: Failure"). Use lab accounts only.

Screenshot: TODO (add from my lab)

## Known false positives
- Shared IPs: an RDS/Citrix server, VPN gateway or NAT where many real users fail logons from one address (e.g. Monday morning after password expiry).
- An app or service configured with several old service-account passwords.
- Note: local console logons often have `ipAddress` = `-` or `127.0.0.1`, so many users failing on one terminal server could trigger it.

## Triage (first steps for an analyst)
1. Which IP? Internal machine or external (VPN/OWA/RDP exposed)?
2. Did **any** of the targeted accounts log on successfully from that IP afterwards (4624)? That account is likely compromised.
3. How many accounts in total? A spray usually goes through a big list alphabetically.
4. Block the IP, reset any account that logged on successfully, and check MFA coverage.

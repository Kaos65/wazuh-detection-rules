# 100102: Linux user added to an admin group (usermod)

| | |
|---|---|
| Level | 10 |
| MITRE ATT&CK | [T1098 Account Manipulation](https://attack.mitre.org/techniques/T1098/) (see MITRE note below) |
| Log source | Linux `usermod` messages (`/var/log/auth.log`) via the Wazuh agent |
| Needs | the custom decoder in [`decoder.xml`](decoder.xml) |
| Automated test | ✅ Pass (Wazuh 4.14.10 test container, 2026-11-22), see [test results](../../docs/test-results.md) |
| My lab | ⚠️ TODO: not yet tested |

## What it detects
A user being added to `sudo` (Ubuntu/Debian), `wheel` (RHEL/Fedora) or `admin` (older Ubuntu) with `usermod -aG`. Members of these groups can run any command as root, so an attacker who adds their own account gets lasting admin rights.

## Why a custom decoder was needed (found by testing)
Wazuh 4.14.10 already alerts when **`gpasswd`** adds someone to `sudo` (built-in rule 2961). But I tested the line that **`usermod -aG sudo`** writes:

```
usermod[3021]: add 'lab.user2' to group 'sudo'
```

and **no decoder matched it**, so no rule could ever fire. `usermod -aG` is the most common way to do this on Ubuntu, so it was a blind spot. [`decoder.xml`](decoder.xml) extracts two fields: `dstuser` (the user) and `group`.

## How it works
- **Decoder** `usermod`: matches log lines from the `usermod` program.
- **Child decoder** `usermod-group-add`: a PCRE2 regex `^add '([^']+)' to group '([^']+)'` captures the user and group. Ubuntu also writes `add 'x' to shadow group 'sudo'`. The regex only matches `to group`, so one change gives one alert, not two.
- **Rule**: `<decoded_as>usermod</decoded_as>` + `<field name="group">^sudo$|^wheel$|^admin$</field>`. Adding a user to normal groups (e.g. `docker`) does not alert.

## Why these thresholds
- Single event, no counting: one occurrence is worth a look.
- **Level 10**, not higher: admins do this legitimately, so it needs review, not an emergency response.

## MITRE note
Newer ATT&CK versions have a more exact sub-technique, **T1098.007 Account Manipulation: Additional Local or Domain Groups**. Wazuh 4.14.10's built-in MITRE database doesn't include it (I checked `mitre.db`), so the rule uses the parent technique T1098 so it shows correctly in the dashboard.

## How to test
**With wazuh-logtest:** paste the line from [`sample.log`](sample.log). Phase 2 should show decoder `usermod` with `dstuser: 'lab.user2'` and `group: 'sudo'`; Phase 3 should show **`id: '100102'`**. The lines in [`benign.log`](benign.log) must **not** show 100102.

**Live in the lab (Ubuntu VM):**
```bash
sudo useradd -m lab.test
sudo usermod -aG sudo lab.test
sudo grep usermod /var/log/auth.log | tail -3
sudo gpasswd -d lab.test sudo
```
The third command confirms the line was logged. Then check the dashboard for 100102. The last command undoes the change.

Screenshot: TODO (add from my lab)

## Known false positives
- Normal admin work: onboarding a new sysadmin. Compare with change tickets.
- Configuration management (Ansible, Puppet) adding admin users. You could whitelist by host with a child rule.

## Triage (first steps for an analyst)
1. Who was added, on which host, and when? Is there an approved change?
2. Who ran the command? Look at the `sudo:` lines just before it in `auth.log`.
3. If unexpected: remove the user from the group (`gpasswd -d <user> sudo`), lock the account, and investigate how the attacker got root in the first place.

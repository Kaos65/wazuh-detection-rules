# Wazuh Detection Rules

Custom Wazuh detection rules for my home lab (Proxmox: Windows Server AD, Ubuntu, pfSense, Wazuh), mapped to MITRE ATT&CK. Every rule has a synthetic sample log that should fire it, a benign log that should not, and automated tests that run in a real Wazuh manager.

## Rules

| ID | Detects | MITRE ATT&CK | Level | Log source | Automated test¹ | My lab |
|---|---|---|---|---|---|---|
| [100100](rules/100100-ssh-brute-force/) | SSH brute force on real accounts (5 in 60 s) | T1110.001 Password Guessing | 10 | Linux sshd | ✅ Pass | ⚠️ TODO: not yet tested |
| [100101](rules/100101-ssh-login-after-brute-force/) | SSH login **succeeds** after a brute force from the same IP | T1110.001, T1078 Valid Accounts | 13 | Linux sshd | ✅ Pass | ⚠️ TODO: not yet tested |
| [100102](rules/100102-linux-sudo-group-add/) | User added to sudo/wheel/admin with `usermod` (custom decoder) | T1098 Account Manipulation | 10 | Linux auth.log | ✅ Pass | ⚠️ TODO: not yet tested |
| [100110](rules/100110-windows-password-spray/) | Password spray: 5 different accounts fail from one IP in 2 min | T1110.003 Password Spraying | 10 | Windows 4625 | ✅ Pass² | ⚠️ TODO: not yet tested |
| [100111](rules/100111-windows-kerberoasting-rc4/) | Kerberoasting: RC4 service ticket requested | T1558.003 Kerberoasting | 12 | Windows 4769 (DC) | ✅ Pass² | ⚠️ TODO: not yet tested |
| [100112](rules/100112-windows-privileged-group-add/) | Member **added** to Domain/Enterprise/Schema Admins or Administrators | T1098 Account Manipulation | 13 | Windows 4728/4732/4756 (DC) | ✅ Pass² | ⚠️ TODO: not yet tested |
| [100120](rules/100120-pfsense-port-scan/) | Port scan: one IP blocked on 15 different ports in 30 s | T1046 Network Service Discovery | 10 | pfSense filterlog | ✅ Pass | ⚠️ TODO: not yet tested |

¹ `tools/test_rules.py` in the official Wazuh 4.14.10 Docker image on 2026-11-22: each rule fires on the last line of its `sample.log` and not before, and never on its `benign.log`. This was a test container, **not** my lab. Full output: [docs/test-results.md](docs/test-results.md).
² Windows rules tested in Wazuh's own test mode (see [docs/testing.md](docs/testing.md#why-windows-samples-need-test-mode)).

## What testing changed

Testing changed most of the rules. Five things the first drafts got wrong (details in [docs/test-results.md](docs/test-results.md)):
1. `if_matched_group` correlation **never fired** in Wazuh 4.14.10, so 100100 uses `if_matched_sid`.
2. Built-in "sibling" rules matched first and **hid** two custom rules, so the hiding rules are listed as parents.
3. Wazuh **already** alerted on privileged group changes, so 100112 became an enrichment rule instead of a duplicate.
4. `usermod -aG sudo` had **no decoder**, so it was invisible. Added a custom decoder.
5. In the real pipeline, a login arriving 0.3 s after the last failure was processed **out of order**, a documented limitation of 100101.

## Repo layout

```
rules/<id>-<name>/      one folder per rule
    rule.xml            the rule
    decoder.xml         custom decoder (100102 only)
    sample.log          synthetic log line(s) that SHOULD fire the rule
    benign.log          look-alike events that should NOT fire it
    README.md           what / MITRE / thresholds / testing / false positives / triage
local_rules.xml         generated: all rules joined, this is what gets deployed
local_decoder.xml       generated: all decoders joined
tools/build_rules.py    checks every rule (valid XML, ID range, MITRE tag) and builds the two files above
tools/test_rules.py     runs every sample/benign log through Wazuh's logtest engine
docs/testing.md         how to deploy and test (logtest, automated, live)
docs/test-results.md    real test output
screenshots/            alerts from my lab
```

## Quick start

```bash
python3 tools/build_rules.py
python3 tools/test_rules.py --docker wazuh-test
```

The first command checks the rules and builds `local_rules.xml` and `local_decoder.xml`. The second runs all tests (needs a Wazuh test container; see [docs/testing.md](docs/testing.md)).

## Sample data

All logs are **synthetic**: fake users (`lab.user1`…), a fake domain (`lab.local`), private lab IPs (`10.10.10.x`) and attacker IPs from ranges reserved for documentation (`203.0.113.x`, `198.51.100.x`). No real organisation's data.

## How this was built

Built with the help of AI (Claude Code).

What I did myself: TODO, filled in as the project progresses (planned: deploy to my lab manager, run the live tests, add screenshots, review every rule).

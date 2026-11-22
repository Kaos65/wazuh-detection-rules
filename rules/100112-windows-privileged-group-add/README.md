# 100112: Member added to a privileged AD group (enrichment)

| | |
|---|---|
| Level | 13 |
| MITRE ATT&CK | [T1098 Account Manipulation](https://attack.mitre.org/techniques/T1098/) (newer ATT&CK: T1098.007, not in Wazuh 4.14.10's MITRE database) |
| Log source | Windows Security log on the **domain controller**, events **4728 / 4732 / 4756** |
| Automated test | ✅ Pass (Wazuh 4.14.10 test container, Windows test mode, 2026-11-22), see [test results](../../docs/test-results.md) |
| My lab | ⚠️ TODO: not yet tested |

## What it detects
Someone being **added** to Domain Admins, Enterprise Admins, Schema Admins or the built-in Administrators group: the quickest way to take over a domain.

## Why it's an "enrichment" rule (found by testing)
I first wrote a rule matching these groups by SID. Testing showed **Wazuh 4.14.10 already alerts on these groups at level 12**, also by SID:

| Built-in | Group | SID |
|---|---|---|
| 60154 | Administrators | `S-1-5-32-544` |
| 60159 | Domain Admins | `...-512` |
| 60166 | Schema Admins | `...-518` |
| 60167 | Enterprise Admins | `...-519` |

Duplicating them would add nothing. But their alerts only say e.g. *"Domain Admins Group Changed"*. They fire for removals too, and don't say who was added or by whom. So this rule is a **child** of those four and adds:
- fires **only for additions** (4728 = global group, 4732 = local group, 4756 = universal group), the attacker's move. Removals still alert through the built-in rules.
- a higher level (**13**).
- a description an analyst can act on: *"CN=Lab User3,... added to privileged group Domain Admins by labadmin."*

## Why SIDs matter (interview point)
Group **names** can be renamed or translated (e.g. on a German Windows: "Domänen-Admins"). The **SID** ending `-512` is always Domain Admins. The built-in rules match by SID, which is why this rule builds on them instead of matching names.

## How to test
**Automated:** [`sample.log`](sample.log) = `Lab User3` added to Domain Admins (fires 100112). [`benign.log`](benign.log) = added to "Helpdesk Staff" (60141 only), and **removed** from Domain Admins (built-in 60159, not 100112).

**Live in the lab (on the DC, PowerShell as admin):**
```powershell
Add-ADGroupMember -Identity "Domain Admins" -Members lab.test
Remove-ADGroupMember -Identity "Domain Admins" -Members lab.test -Confirm:$false
```
Expected: 100112 for the add, built-in 60159 for the removal. Requires "Audit Security Group Management" (Success) on DCs.

Screenshot: TODO (add from my lab)

## Known false positives
- Approved admin changes (new IT staff). Compare with change tickets.
- Some installers (e.g. Exchange or SCCM setup) temporarily change privileged groups.

## Triage (first steps for an analyst)
1. Was there an approved change? Ask the person in `subjectUserName`.
2. If not: remove the member **immediately**, disable both accounts involved, and escalate. This is a likely domain compromise.
3. Look for what the new admin did next (logons to DCs, new GPOs, new accounts).

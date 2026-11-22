# 100111: Possible Kerberoasting (RC4 service ticket)

| | |
|---|---|
| Level | 12 |
| MITRE ATT&CK | [T1558.003 Steal or Forge Kerberos Tickets: Kerberoasting](https://attack.mitre.org/techniques/T1558/003/) |
| Log source | Windows Security log on the **domain controller**, event **4769** |
| Automated test | ✅ Pass (Wazuh 4.14.10 test container, Windows test mode, 2026-11-22), see [test results](../../docs/test-results.md) |
| My lab | ⚠️ TODO: not yet tested |

## What it detects
**Kerberoasting**: any domain user can ask the DC for a service ticket for an account that has an SPN (a "service account"). Part of that ticket is encrypted with the service account's password. The attacker takes the ticket offline and cracks it. With **RC4** encryption (type `0x17`) that is far faster than with AES, so attack tools ask for RC4 on purpose.

## How it works
- Event **4769** = "A Kerberos service ticket was requested."
- `ticketEncryptionType` = `0x17` → RC4. (AES = `0x11` / `0x12`.)
- `serviceName` must **not** end in `$` (computer accounts have long random passwords, so they're not worth roasting) and must not be `krbtgt`.
- **Parents** `60106,92651`: 60106 = Windows logon success (includes 4769). **92651** is a silent built-in rule that catches any event with a client IPv4 address, which real 4769 events have. Testing showed it hid this rule, so it's listed as a parent too.

## Why these thresholds
- Single event, no counting: in a modern domain where all accounts support AES, an RC4 service ticket should be rare. One is worth investigating.
- **Level 12**: Kerberoasting is a common step toward domain admin, because service accounts often have high privileges and old passwords.
- No `frequency` rule yet (e.g. "10 different services in 1 minute") because I have no baseline of normal RC4 traffic. A possible next step.

## How to test
**Automated:** [`sample.log`](sample.log) = RC4 ticket for `svc_sql` (fires). [`benign.log`](benign.log) = an AES ticket for `svc_sql`, and an RC4 ticket for computer account `FILESRV01$` (neither fires).

**Live in the lab (only in my own lab domain):**
1. On the DC, enable "Audit Kerberos Service Ticket Operations" (Success) in the Advanced Audit Policy.
2. Create a test service account with an SPN: `setspn -S MSSQLSvc/sql01.lab.local:1433 LAB\svc_sql`
3. From a domain-joined client, as a normal user, request a ticket in PowerShell:
   ```powershell
   Add-Type -AssemblyName System.IdentityModel
   New-Object System.IdentityModel.Tokens.KerberosRequestorSecurityToken -ArgumentList 'MSSQLSvc/sql01.lab.local:1433'
   ```
4. Check event 4769 on the DC: the encryption type will be 0x17 only if RC4 is allowed for that account. Microsoft is phasing RC4 out of Kerberos, so on an up-to-date DC you may only see AES (0x12). Record what you actually see; that result is useful too.

Screenshot: TODO (add from my lab)

## Known false positives
- Old applications or non-Windows systems that only support RC4.
- Service accounts whose password hasn't been changed since before AES was enabled in the domain. They may not have AES keys, so the DC falls back to RC4.
- Both are real security issues worth fixing anyway (enable AES on the account, reset its password).

## Triage (first steps for an analyst)
1. Who requested it (`targetUserName`) and from which IP? Is that user expected to use that service?
2. Did the same user request tickets for **many** services in a short time? That's typical of tools like Rubeus or Impacket.
3. How privileged is the service account, and how old is its password?
4. If suspicious: reset the service account password (long and random, or use a gMSA), and investigate the requesting machine.

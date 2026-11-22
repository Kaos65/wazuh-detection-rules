# 100120: Port scan seen by pfSense

| | |
|---|---|
| Level | 10 |
| MITRE ATT&CK | [T1046 Network Service Discovery](https://attack.mitre.org/techniques/T1046/) |
| Log source | pfSense `filterlog` (firewall log) sent to Wazuh by syslog |
| Automated test | ✅ Pass (Wazuh 4.14.10 test container, 2026-11-22), see [test results](../../docs/test-results.md) |
| My lab | ⚠️ TODO: not yet tested |

## What it detects
One source IP being **blocked on 15 different destination ports** within 30 seconds: someone mapping which services are open (e.g. `nmap`).

## How it works
- Built-in decoder `pf` reads pfSense's comma-separated `filterlog` lines (`srcip`, `dstip`, `dstport`, `action`...).
- Built-in rule **87701** matches each **block**.
- `<if_matched_sid>87701</if_matched_sid>` + `frequency="15"` + `timeframe="30"`: 15 blocks in 30 seconds...
- `<same_srcip />`: ...from the same source IP...
- `<different_dstport />`: ...each to a **different** port.

## Why these thresholds
- **Built-in 87702** fires on 18 blocks in 45 s from one IP, **even to the same port**. A client retrying a blocked connection to port 443 is noisy but not a scan. Requiring **different ports** is a much stronger sign of reconnaissance; see [`benign.log`](benign.log) (15 blocks to port 443 only, which does not fire).
- **15 ports / 30 s**: a default `nmap` scan checks 1,000 ports in seconds, so it passes this easily, while normal traffic almost never hits 15 different blocked ports that fast. A slow scan (`nmap -T1`) would get past it. These are **starting values**.
- **Level 10**: reconnaissance often comes before an attack, but on an internet-facing firewall scans are constant, so you may want this lower for WAN traffic and higher for scans from **inside** your network.

## How to test
**With wazuh-logtest:** paste the 15 lines of [`sample.log`](sample.log) in one session. Lines 1–14 show 87701, line 15 shows **`id: '100120'`**.

**Live in the lab (only against my own lab):**
1. pfSense: Status → System Logs → Settings → enable remote logging to the Wazuh manager's IP, and make sure the default block rule is logged.
2. Wazuh: the manager must accept syslog from pfSense (a `<remote>` block with `<connection>syslog</connection>` and `<allowed-ips>` in `ossec.conf`).
3. From a lab VM on a blocked side of pfSense: `nmap -Pn -p 1-100 <target-ip>`

Screenshot: TODO (add from my lab)

## Known false positives
- Vulnerability scanners and monitoring tools (Nessus, OpenVAS, network discovery). Whitelist their IPs with a level-0 child rule.
- A misconfigured app trying many ports (e.g. a game or P2P client behind the firewall).
- Internet background noise on the WAN interface is constant, so expect many alerts there.

## Triage (first steps for an analyst)
1. Internal or external source? An **internal** host scanning is much more serious (possible compromised machine).
2. Which ports? Scans for 445/3389/22 suggest looking for remote access or file shares.
3. Was anything **allowed** from that IP afterwards (pass events)?
4. External: usually just record it, and block repeat offenders. Internal: isolate the host and investigate.

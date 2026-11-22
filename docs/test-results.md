# Test results

These are real outputs, copied from the terminal. Nothing here is edited or invented.

| | |
|---|---|
| Date | 2026-11-22 |
| Wazuh version | 4.14.10 (official `wazuh/wazuh-manager:4.14.10` Docker image) |
| Where | A throwaway Docker container, **not** my home lab |
| Windows rules | Tested in Wazuh's own test mode (base rule 60000 set to `decoded_as json`, as Wazuh's `ruleset/testing/runtests.py` does) |

## 1. Automated logtest suite: `python3 tools/test_rules.py --docker wazuh-test`

`sample.log` must fire the rule on the last line only; `benign.log` must never fire it.

```
PASS  100100-ssh-brute-force                 sample.log  rule per line: ['5760', '5760', '5760', '5760', '100100']
PASS  100100-ssh-brute-force                 benign.log  rule per line: ['5760', '5760', '5715']
PASS  100101-ssh-login-after-brute-force     sample.log  rule per line: ['5760', '5760', '5760', '5760', '100100', '100101']
PASS  100101-ssh-login-after-brute-force     benign.log  rule per line: ['5715']
PASS  100102-linux-sudo-group-add            sample.log  rule per line: ['100102']
PASS  100102-linux-sudo-group-add            benign.log  rule per line: [None, None]
PASS  100110-windows-password-spray          sample.log  rule per line: ['60122', '60122', '60122', '60122', '100110']
PASS  100110-windows-password-spray          benign.log  rule per line: ['60122', '60122', '60122', '60122', '60122']
PASS  100111-windows-kerberoasting-rc4       sample.log  rule per line: ['100111']
PASS  100111-windows-kerberoasting-rc4       benign.log  rule per line: ['92651', '92651']
PASS  100112-windows-privileged-group-add    sample.log  rule per line: ['100112']
PASS  100112-windows-privileged-group-add    benign.log  rule per line: ['60141', '60159']
PASS  100120-pfsense-port-scan               sample.log  rule per line: ['87701', '87701', '87701', '87701', '87701', '87701', '87701', '87701', '87701', '87701', '87701', '87701', '87701', '87701', '100120']
PASS  100120-pfsense-port-scan               benign.log  rule per line: ['87701', '87701', '87701', '87701', '87701', '87701', '87701', '87701', '87701', '87701', '87701', '87701', '87701', '87701', '87701']
0 failure(s), 0 skipped
```

## 2. Real pipeline test (log file → logcollector → analysisd → alerts.json)

The test manager was configured to read a log file (`<localfile>`), and sample lines were appended to it, like events arriving on a real manager. Windows rules were not part of this (they need a real Windows agent).

Run A: all Linux + pfSense sample lines appended 0.3 s apart:

```
alerts in order: ['5760', '5760', '5760', '5715', '5760', '100102', '100100', '100120']
custom rules fired: ['100100', '100102', '100120']
```

100101 did **not** fire: the login success (5715) was processed before the 5th failure. Wazuh analyses events on several threads, so lines arriving a fraction of a second apart can be handled out of order.

Run B: 5 failures 1 s apart, then the successful login 3 s later:

```
alerts in order: ['5760', '5760', '5760', '5760', '100100', '100101']
```

100101 fired as designed. Known limitation recorded in the 100101 README.

## 3. Findings while testing (what changed because of the tests)

1. **`<if_matched_group>` never fired** in Wazuh 4.14.10, neither in logtest nor in the real pipeline, not even Wazuh's own built-in rule 40111. 100100 was redesigned to use `<if_matched_sid>5760</if_matched_sid>`, which works.
2. **Failures for non-existent users** hit rule 5710, not 5760, so a rule counting only 5760 misses username guessing (covered by built-in 5712).
3. **Sibling rules can hide custom rules.** Built-in 92651 (level 0) caught 4769 events first, and built-in 60159 caught the Domain Admins event first. Fixed by listing those rules as parents (`if_sid`).
4. **Wazuh already alerts on privileged group changes** (60154, 60159, 60166, 60167). 100112 was changed from a duplicate into an enrichment rule (additions only, says who/what/by whom).
5. **`usermod -aG sudo` had no decoder** in Wazuh 4.14.10, so it was invisible. Added a custom decoder.

## 4. My home lab

TODO: not yet tested. I'll run `sudo python3 tools/test_rules.py` on my lab manager and the live tests in each rule's README, then record the results and screenshots here.

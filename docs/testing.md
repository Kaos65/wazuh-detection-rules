# Testing guide

Three levels of testing, from quickest to most realistic:

| Level | What it proves | Where |
|---|---|---|
| 1. `wazuh-logtest` by hand | The decoder and rule match a log line | Any Wazuh manager |
| 2. `tools/test_rules.py` | Every rule fires on its `sample.log` (at the right line) and **not** on its `benign.log` | Wazuh manager or a Docker test container |
| 3. Live test | The whole chain works: real event → agent → manager → alert in the dashboard | My lab only |

## Deploy the rules to a Wazuh manager

Rules live one per folder in `rules/`. The build script joins them into the two files Wazuh loads:

```bash
python3 tools/build_rules.py
```

Then on the Wazuh manager (back up the old files first):

```bash
sudo cp /var/ossec/etc/rules/local_rules.xml /var/ossec/etc/rules/local_rules.xml.bak
sudo cp local_rules.xml /var/ossec/etc/rules/local_rules.xml
sudo cp local_decoder.xml /var/ossec/etc/decoders/local_decoder.xml
sudo chown wazuh:wazuh /var/ossec/etc/rules/local_rules.xml /var/ossec/etc/decoders/local_decoder.xml
sudo systemctl restart wazuh-manager
sudo systemctl status wazuh-manager
```

If the manager fails to start, a rule has an error. Check `sudo tail -50 /var/ossec/logs/ossec.log`, and restore the `.bak` file if needed.

## Level 1: wazuh-logtest by hand

```bash
sudo /var/ossec/bin/wazuh-logtest
```

Paste a line from a rule's `sample.log` and read the three phases:
- **Phase 1** (pre-decoding): timestamp, hostname and program name were split off.
- **Phase 2** (decoding): which decoder matched and which fields it extracted (e.g. `srcip`).
- **Phase 3** (rules): which rule matched (`id`), its `level`, and `**Alert to be generated.`

For counting rules (frequency), paste the lines one after another **in the same session**; logtest remembers earlier lines. Press `Ctrl+C` to quit.

## Level 2: automated tests

On the Wazuh manager (copy this repo there first, e.g. with `git clone`):

```bash
sudo python3 tools/test_rules.py
```

Windows samples are **skipped** on a real manager (see below). To run everything, use a throwaway Wazuh container (Docker Desktop works on Windows 11):

```bash
docker run -d --name wazuh-test wazuh/wazuh-manager:4.14.10
python3 tools/test_rules.py --docker wazuh-test
docker rm -f wazuh-test
```

The first command starts a test manager, the second deploys the rules, restarts it and tests, and the third deletes the container afterwards.

### Why Windows samples need test mode

A Windows agent sends events in a raw format, and Wazuh's base Windows rule **60000** only accepts that format (`decoded_as windows_eventchannel`). The `sample.log` files contain the **decoded** JSON you see in alerts, which is far easier to read and write. Wazuh's own ruleset test suite (`ruleset/testing/runtests.py`) solves this by switching rule 60000 to `decoded_as json` during tests. `--docker` mode does exactly the same, **inside the throwaway container only**. Never change rule 60000 on a real manager.

## Level 3: live tests in the lab

Each rule's README has a "Live in the lab" section with the exact steps. After a live test:
1. Find the alert in the Wazuh dashboard (Threat Hunting → filter `rule.id: 1001*`).
2. Take a screenshot and save it in `screenshots/` as `<rule-id>-<short-name>.png`.
3. Update the rule's README and the table in the main README from ⚠️ to ✅, with the date.

Only attack systems in my own lab.

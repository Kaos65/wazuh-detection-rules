"""
test_rules.py - run every rule's sample logs through Wazuh's logtest engine.

For each folder rules/<id>-<name>/ it checks:
  sample.log  -> rule <id> must fire on the LAST line, and not before it
                 (this also proves the threshold: e.g. 5 failures fire, 4 do not)
  benign.log  -> rule <id> must NOT fire on any line (false-positive check)

Windows samples (lines starting with {"win":) are in the DECODED format you
see in Wazuh alerts. Wazuh's base Windows rule 60000 only accepts events
straight from an agent, so - exactly like Wazuh's own ruleset test suite
(ruleset/testing/runtests.py) - the --docker mode switches rule 60000 to
"decoded_as json" inside the throwaway test container. On a real manager
this script never changes 60000: it SKIPS the Windows samples instead, and
you test those rules live (see docs/testing.md).

Each file gets its own logtest session, so tests don't affect each other.

Run it ON the Wazuh manager (root is needed to use the socket):
    sudo python3 tools/test_rules.py
  (deploy local_rules.xml / local_decoder.xml to the manager first)

Or against a THROWAWAY Wazuh manager container (deploys, restarts, then tests):
    python3 tools/test_rules.py --docker <container-name>
"""
import json
import socket
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOCKET_PATH = "/var/ossec/queue/sockets/logtest"


def logtest_request(command, parameters):
    """Send one request to the logtest socket and return the reply's 'data' part."""
    message = json.dumps({"version": 1,
                          "origin": {"name": "test_rules.py", "module": "test_rules.py"},
                          "command": command, "parameters": parameters}).encode()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.connect(SOCKET_PATH)
        conn.send(struct.pack("<I", len(message)) + message)
        size = struct.unpack("<I", conn.recv(4, socket.MSG_WAITALL))[0]
        reply = json.loads(conn.recv(size, socket.MSG_WAITALL))
    if reply.get("error"):
        raise RuntimeError(f"logtest error: {reply}")
    return reply["data"]


def run_logtest(lines):
    """Process lines in ONE session; return the rule ID that matched each line (or None)."""
    token, fired = None, []
    for line in lines:
        if line.startswith('{"win":'):
            params = {"event": line, "log_format": "eventchannel", "location": "EventChannel"}
        else:
            params = {"event": line, "log_format": "syslog", "location": "/var/log/syslog"}
        if token:
            params["token"] = token
        data = logtest_request("log_processing", params)
        token = data.get("token", token)
        rule = data.get("output", {}).get("rule", {})
        fired.append(rule.get("id"))
    if token:
        logtest_request("remove_session", {"token": token})
    return fired


def windows_test_mode():
    """True if base rule 60000 accepts decoded JSON (only in a test container)."""
    base = Path("/var/ossec/ruleset/rules/0575-win-base_rules.xml").read_text()
    rule_60000 = base.split('<rule id="60000"', 1)[1].split("</rule>", 1)[0]
    return "<decoded_as>json</decoded_as>" in rule_60000


def run_tests():
    failures = skipped = 0
    windows_ok = windows_test_mode()
    for folder in sorted(p for p in (ROOT / "rules").iterdir() if p.is_dir()):
        rule_id = folder.name.split("-")[0]
        for kind in ("sample", "benign"):
            log_file = folder / f"{kind}.log"
            if not log_file.exists():
                continue
            lines = [l for l in log_file.read_text(encoding="utf-8").splitlines() if l.strip()]
            if lines[0].startswith('{"win":') and not windows_ok:
                skipped += 1
                print(f"SKIP  {folder.name:38} {kind + '.log':11} Windows sample: needs --docker test mode, or test live")
                continue
            fired = run_logtest(lines)
            if kind == "sample":
                ok = fired[-1] == rule_id and rule_id not in fired[:-1]
            else:
                ok = rule_id not in fired
            failures += not ok
            print(f"{'PASS' if ok else 'FAIL'}  {folder.name:38} {kind + '.log':11} rule per line: {fired}")
    print(f"\n{failures} failure(s), {skipped} skipped")
    return failures


def docker(container, *args):
    subprocess.run(["docker", "exec", container, *args], check=True)


def run_in_docker(container):
    """Deploy to a THROWAWAY Wazuh container, enable Windows test mode, restart, run tests there."""
    for src, dest in (("local_rules.xml", "/var/ossec/etc/rules/local_rules.xml"),
                      ("local_decoder.xml", "/var/ossec/etc/decoders/local_decoder.xml")):
        if (ROOT / src).exists():
            subprocess.run(["docker", "cp", str(ROOT / src), f"{container}:{dest}"], check=True)
            docker(container, "chown", "wazuh:wazuh", dest)
    # Same change Wazuh's own runtests.py makes so Windows rules can be tested with JSON samples.
    docker(container, "sed", "-i",
           "/<rule id=\"60000\"/,/<\\/rule>/{s#<decoded_as>windows_eventchannel</decoded_as>#<decoded_as>json</decoded_as>#;/<category>ossec<\\/category>/d}",
           "/var/ossec/ruleset/rules/0575-win-base_rules.xml")
    print("Restarting the Wazuh manager in the container...")
    docker(container, "/var/ossec/bin/wazuh-control", "restart")
    docker(container, "bash", "-c", "until [ -S " + SOCKET_PATH + " ]; do sleep 1; done")
    subprocess.run(["docker", "exec", container, "rm", "-rf", "/tmp/wdr"], check=True)
    subprocess.run(["docker", "exec", container, "mkdir", "-p", "/tmp/wdr/tools"], check=True)
    subprocess.run(["docker", "cp", str(ROOT / "rules"), f"{container}:/tmp/wdr/rules"], check=True)
    subprocess.run(["docker", "cp", __file__, f"{container}:/tmp/wdr/tools/test_rules.py"], check=True)
    result = subprocess.run(["docker", "exec", container, "/var/ossec/framework/python/bin/python3",
                             "/tmp/wdr/tools/test_rules.py"])
    return result.returncode


if __name__ == "__main__":
    if "--docker" in sys.argv:
        sys.exit(run_in_docker(sys.argv[sys.argv.index("--docker") + 1]))
    sys.exit(1 if run_tests() else 0)

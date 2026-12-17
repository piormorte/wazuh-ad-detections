#!/usr/bin/env python3
"""Replay the test cases through wazuh-logtest and check which rule fires.

Runs inside the wazuh-manager container (stdlib only). Each case is a list of
Windows Security events in the compact form used by tests/cases.json; the
script expands them into the JSON the Wazuh agent sends for the EventChannel,
sends them over the logtest socket in one session (so frequency rules see the
earlier events) and compares the rule that fired on the last event.

Usage: run_cases.py CASES_JSON [--dump] [--only NAME]
"""
import argparse
import json
import socket
import struct
import sys

SOCKET = "/var/ossec/queue/sockets/logtest"

SYSTEM_DEFAULTS = {
    "providerName": "Microsoft-Windows-Security-Auditing",
    "providerGuid": "{54849625-5478-4994-a5ba-3e3b0328c30d}",
    "version": "0",
    "level": "0",
    "opcode": "0",
    "keywords": "0x8020000000000000",
    "systemTime": "2026-12-10T14:02:11.000000000Z",
    "eventRecordID": "100",
    "processID": "780",
    "threadID": "1520",
    "channel": "Security",
    "computer": "DC01.corp.example.com",
    "severityValue": "AUDIT_SUCCESS",
    "message": "Test event",
}


def build_event(spec, index):
    system = dict(SYSTEM_DEFAULTS)
    system.update(spec.get("system", {}))
    system["eventID"] = str(spec["eventID"])
    system["eventRecordID"] = str(100 + index)
    if spec.get("failure"):
        system["severityValue"] = "AUDIT_FAILURE"
        system["keywords"] = "0x8010000000000000"
    return {"win": {"system": system, "eventdata": spec.get("eventdata", {})}}


def _recv_exact(sock, size):
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ConnectionError("logtest socket closed")
        data += chunk
    return data


def logtest(event, token=None):
    params = {"event": event, "log_format": "json", "location": "EventChannel"}
    if token:
        params["token"] = token
    payload = json.dumps({
        "version": 1,
        "origin": {"name": "wazuh-ad-detections", "module": "tests"},
        "command": "log_processing",
        "parameters": params,
    }).encode()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.connect(SOCKET)
        sock.sendall(struct.pack("<I", len(payload)) + payload)
        size = struct.unpack("<I", _recv_exact(sock, 4))[0]
        reply = json.loads(_recv_exact(sock, size))
    if reply.get("error"):
        raise RuntimeError(f"logtest error: {reply}")
    return reply["data"]


def run_case(case):
    """Send every event of a case in one logtest session; return the rule each event hit."""
    token = None
    rules = []
    events = []
    for spec in case["events"]:
        events.extend([spec] * int(spec.get("repeat", 1)))
    for i, spec in enumerate(events):
        data = logtest(build_event(spec, i), token)
        token = data.get("token", token)
        rules.append(data.get("output", {}).get("rule", {}))
    return rules


def check(case, rules):
    """'rule' and 'level' are checked on the last event; 'not_rules' on every event."""
    expect = case["expect"]
    rule = rules[-1]
    rid, level = rule.get("id"), rule.get("level")
    if "rule" in expect and rid != str(expect["rule"]):
        return f"expected rule {expect['rule']}, got {rid} ({rule.get('description')})"
    if "level" in expect and level != expect["level"]:
        return f"expected level {expect['level']}, got {level}"
    banned = [str(r) for r in expect.get("not_rules", [])]
    for i, hit in enumerate(rules, 1):
        if hit.get("id") in banned:
            return f"rule {hit['id']} fired on event {i} of {len(rules)} ({hit.get('description')})"
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cases")
    ap.add_argument("--dump", action="store_true", help="print the rule each case hits, check nothing")
    ap.add_argument("--only", help="run one case by name")
    args = ap.parse_args()

    with open(args.cases, encoding="utf-8") as fh:
        cases = json.load(fh)["cases"]
    if args.only:
        cases = [c for c in cases if c["name"] == args.only]

    failures = 0
    for case in cases:
        rules = run_case(case)
        rule = rules[-1]
        summary = f"{rule.get('id')} L{rule.get('level')} {rule.get('description')}"
        if args.dump:
            print(f"{case['name']:45} {summary}")
            continue
        problem = check(case, rules)
        if problem:
            failures += 1
            print(f"FAIL {case['name']}: {problem}")
        else:
            print(f"ok   {case['name']:45} {summary}")
    if not args.dump:
        print(f"\n{len(cases) - failures}/{len(cases)} cases passed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())

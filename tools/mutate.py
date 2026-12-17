#!/usr/bin/env python3
"""Mutation check: break every rule on purpose and make sure the tests notice.

Each mutation removes or loosens one condition that a benign test case relies
on. All mutations are applied at once, tools/test.sh runs, and every expected
case must fail. The mutated rules go to a temporary folder passed to test.sh
as RULES_DIR, so rules/ is never modified, even if the run is interrupted. Usage: python tools/mutate.py
"""
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
RULES = ROOT / "rules" / "ad_attacks_rules.xml"

# (what to change, replacement, case that must fail)
MUTATIONS = [
    ('    <field name="win.eventdata.serviceName" type="pcre2" negate="yes">(?i)\\$$|^krbtgt$</field>\n', "",
     "kerberoast_benign_rc4_computer_account"),
    ("    <different_field>win.eventdata.serviceName</different_field>\n", "",
     "kerberoast_benign_same_service_repeated"),
    ('<field name="win.eventdata.preAuthType">^0$</field>', '<field name="win.eventdata.preAuthType">^\\d+$</field>',
     "asrep_benign_normal_preauth"),
    ('    <field name="win.eventdata.subjectUserName" type="pcre2" negate="yes">\\$$</field>\n', "",
     "dcsync_benign_domain_controller"),
    ('    <field name="win.eventdata.objectClass">^user$</field>\n', "",
     "spn_benign_computer_account"),
    ("    <if_matched_sid>60122</if_matched_sid>\n    <same_field>win.eventdata.ipAddress</same_field>\n",
     "    <if_matched_sid>60122</if_matched_sid>\n",
     "password_spray_benign_users_from_different_sources"),
    ('<rule id="100161" level="12" frequency="5"', '<rule id="100161" level="12" frequency="3"',
     "password_spray_benign_four_users"),
    ("    <different_field>win.eventdata.targetUserName</different_field>\n"
     "    <description>Possible password spraying (Kerberos)",
     "    <description>Possible password spraying (Kerberos)",
     "password_spray_benign_one_user_retrying"),
    ('<field name="win.eventdata.logonType">^9$</field>', '<field name="win.eventdata.logonType">^\\d+$</field>',
     "pass_the_hash_condition_other_logon_type_synthetic"),
]


def main():
    original = RULES.read_text(encoding="utf-8")
    if not original.strip():
        sys.exit("rules file is empty; refusing to run")
    mutated = original
    for old, new, _ in MUTATIONS:
        if mutated.count(old) != 1:
            sys.exit(f"mutation target not found exactly once: {old.strip()}")
        mutated = mutated.replace(old, new)
    with tempfile.TemporaryDirectory() as tmp:
        (pathlib.Path(tmp) / RULES.name).write_text(mutated, encoding="utf-8")
        # shutil.which follows PATH, so on Windows it finds Git Bash rather than
        # C:\\Windows\\System32\\bash.exe (WSL), which CreateProcess would pick.
        bash = shutil.which("bash") or "bash"
        run = subprocess.run([bash, str(ROOT / "tools" / "test.sh")], capture_output=True, text=True,
                             env={**os.environ, "RULES_DIR": tmp.replace("\\", "/")})
        out = run.stdout
    print(out)
    if "cases passed" not in out:
        print(run.stderr)
        sys.exit("the test run did not complete, so nothing was checked")
    failed = {line.split()[1].rstrip(":") for line in out.splitlines() if line.startswith("FAIL ")}
    missed = [case for _, _, case in MUTATIONS if case not in failed]
    if missed:
        print("Mutations the tests did NOT catch:", ", ".join(missed))
        return 1
    print(f"All {len(MUTATIONS)} mutations caught by the tests.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

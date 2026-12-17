# 🛡️ Wazuh AD Detections

> Wazuh rules that detect common **Active Directory attacks** in a domain controller's Security log, mapped to **MITRE ATT&CK**, with every rule tested on a real Wazuh manager in CI.

[![test-rules](https://github.com/piormorte/wazuh-ad-detections/actions/workflows/test-rules.yml/badge.svg)](.github/workflows/test-rules.yml)
[![Wazuh](https://img.shields.io/badge/Wazuh-4.14-3595F9)](https://wazuh.com/)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-5%20techniques-B31B1B)](#-detections)

## 🚨 Detections

| Rule | Level | Detects | MITRE ATT&CK | Event |
|---|---|---|---|---|
| 100110 | 10 | Kerberoasting: RC4 service ticket for a user-run service | T1558.003 | 4769 |
| 100111 | 13 | Kerberoasting burst: RC4 tickets for 5 services from one source in 2 min | T1558.003 | 4769 |
| 100120 | 10 | AS-REP roasting: TGT issued without pre-authentication | T1558.004 | 4768 |
| 100130 | 14 | DCSync: replication rights used by an account that is not a DC | T1003.006 | 4662 |
| 100140 | 12 | SPN added to a user account (targeted Kerberoasting) | T1558.003 | 5136 |
| 100160 | 12 | Password spraying over NTLM: failures for 5 users from one address | T1110.003 | 4625 |
| 100161 | 12 | Password spraying over Kerberos: pre-auth failures for 5 users | T1110.003 | 4771 |
| 100170 | 10 | Logon type 9 through `seclogo`, the pattern of pass-the-hash tools | T1550.002 | 4624 |

Changes to **Domain Admins** and **Enterprise Admins** are not repeated here: Wazuh's built-in rules 60159 and 60167 already alert on them at level 12, and the tests check that they do.

All rules are in [`rules/ad_attacks_rules.xml`](rules/ad_attacks_rules.xml), each with a comment on what it looks for and why.

## 🧪 How the rules are tested

[`tools/test.sh`](tools/test.sh) starts a throwaway `wazuh/wazuh-manager:4.14.11` container, loads the rules and replays the events in [`tests/cases.json`](tests/cases.json) through `wazuh-logtest`.

- **27 cases.** Every attack has at least one look-alike benign event that must **not** fire, for example:
  - a computer account with an RC4 ticket;
  - a domain controller replicating;
  - one user mistyping their own password eight times;
  - four users failing from the same address, one fewer than the threshold.
- **Load errors fail the build.** Wazuh skips a rule with a bad parent and only logs a warning, so the test reads the manager log and fails on any warning or error.
- **Mutation check.** [`tools/mutate.py`](tools/mutate.py) removes or loosens one condition in every rule and confirms that a test fails for each one. This shows that the benign cases actually exercise each condition, not just the rule as a whole.

The sample events are hand-written from Microsoft's documented event fields, with example names (`CORP.EXAMPLE.COM`, `10.0.10.x`), not captured from a production domain.

Run it locally (needs Docker and Bash):

```bash
bash tools/test.sh
python3 tools/mutate.py
```

## 🔍 What the tests uncovered

- **A rule that could never fire.** The first NTLM spray rule sat under rule 60104, but Wazuh sends 4625 failures on to 60105 and 60122, so the rule never saw them. Kerberos (4771) and NTLM (4625) now have separate rules, each under the parent its event really reaches. The parents in the rules were found by replaying events, not guessed.
- **A rule whose parent was silently ignored.** Wazuh loads rule files in name order. A file named `09xx-…` loaded before `0955-WEF-baseline_rules.xml`, where parent 67022 is defined, and Wazuh only logged a warning. That is why the file has no number and why the test fails on warnings.

## 📦 Deploying

1. Copy `rules/ad_attacks_rules.xml` to `/var/ossec/etc/rules/` on the manager and restart it.
2. On the domain controllers, enable these audit subcategories:
   - Kerberos Authentication Service and Kerberos Service Ticket Operations (4768, 4769, 4771);
   - Logon (4624, 4625);
   - Directory Service Access, with a SACL on the domain object (4662);
   - Directory Service Changes (5136).
3. **Do not deploy** `decoders/0005-test_windows_eventchannel.xml`. It only exists so `wazuh-logtest` can decode Windows events in the test container; a real manager has the built-in decoder.

## ⚠️ Known false positives

| Rule | Expected benign cause |
|---|---|
| 100110 | Old applications or service accounts that still only support RC4 |
| 100120 | Accounts that genuinely need pre-authentication disabled (list them and tune) |
| 100140 | Admins registering a service on a user service account |
| 100160 / 100161 | A shared NAT or proxy address with many users failing at once |
| 100170 | Admins using `runas /netonly` |

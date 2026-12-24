# soc-triage-kit

[Русская версия](README.ru.md)

A command-line tool that turns an exported SIEM alert into a first draft of a triage note, plus a few Sigma rules with test logs and short playbooks in English and Russian. It is written for L1 SOC analysts who copy indicators between tools by hand.

**Status:** early version (0.1.0). It has been tested only on synthetic alerts, and the reputation lookups only on simulated API answers. Check its output before you rely on it.

## What it does

- Reads an alert exported as JSON, NDJSON, CSV or plain text, including the JSON export of Splunk search results and Elasticsearch responses.
- Extracts IPs, domains, URLs, e-mail addresses and MD5, SHA-1 and SHA-256 hashes. It understands defanged values such as `hxxps://login[.]example`.
- Decodes `powershell -EncodedCommand` and searches the decoded text too. It never runs anything.
- Maps the alert to MITRE ATT&CK (v20.2) with 16 readable rules, and spots a successful logon after repeated failures from the same address.
- Suggests a priority and lists the reasons. The decision stays with the analyst.
- Writes the note in English or Russian as Markdown, or as JSON for scripts.
- Looks up reputation in VirusTotal and AbuseIPDB, only if you ask for it.

It needs Python 3.10 or newer and has no other dependencies.

## Install

```bash
git clone https://github.com/ttiimmaa123/soc-triage-kit
cd soc-triage-kit
python -m pip install .
```

## Use

```bash
soc-triage note examples/ssh_bruteforce_splunk.json
soc-triage note examples/encoded_powershell.json --lang ru -o note.md
soc-triage note examples/phishing.csv --internal-domain corp.example
soc-triage iocs examples/phishing.csv
```

The first command starts its note like this ([full note](examples/ssh_bruteforce_note.en.md)):

```text
# Triage note: `Excessive Failed Logins Followed By Success`

**Suggested priority: high**

Why:

- A successful logon came after 7 failures from the same address (high)
- Five or more failed SSH/PAM logons (medium)
```

`--internal-domain` marks your own domain as internal. You can repeat it.

## Reputation lookups

Lookups are off by default, and without `--enrich` the tool makes no network connections. To turn them on, set one or both keys and add `--enrich`:

```bash
export VT_API_KEY=...
export ABUSEIPDB_API_KEY=...
soc-triage note alert.json --enrich --internal-domain corp.example
```

**What is sent:** public IPs (both services), and public domains and file hashes (VirusTotal only). URLs, e-mail addresses, private and reserved addresses, and domains under `--internal-domain` are never sent. A domain that you did not mark as internal can be sent, so set that option before the first lookup.

**Limits:** at most 10 indicators per run (`--max-lookups`) and a 15-second pause between VirusTotal requests (`--vt-delay`), because its public API allows 4 requests a minute.

**Terms:** VirusTotal says its [public API](https://docs.virustotal.com/docs/public-vs-premium-api) must not be used in commercial products or in business workflows that do not contribute new files. For work in a company, check that your key allows it.

**Results:** `malicious` means at least 3 VirusTotal engines or an AbuseIPDB score of 75 or more. `suspicious` means 1 or 2 engines or a score of 25 to 74. These thresholds are this project's choice.

## Sigma rules

| Rule | ATT&CK |
| --- | --- |
| [PowerShell started with an encoded command](rules/windows/proc_creation_win_powershell_encoded_command.yml) | T1059.001, T1027.010 |
| [File download with certutil](rules/windows/proc_creation_win_certutil_download.yml) | T1105 |
| [Windows Security log cleared](rules/windows/win_security_log_cleared.yml) | T1685.005 |
| [Member added to the local Administrators group](rules/windows/win_security_member_added_to_local_admins.yml) | T1098.007 |
| [Shell connection through /dev/tcp](rules/linux/proc_creation_lnx_dev_tcp_shell.yml) | T1059.004 |

Each rule has a file in [`rules/testlogs`](rules/testlogs) with events that must match and events that must not. The tests parse every rule with pySigma and run it against its events with a small matcher. The rules have not been run in a production SIEM, so tune them before you use them.

## Playbooks

| Topic | English | Russian |
| --- | --- | --- |
| Password guessing | [en](playbooks/en/brute-force.md) | [ru](playbooks/ru/brute-force.md) |
| Reported phishing | [en](playbooks/en/phishing.md) | [ru](playbooks/ru/phishing.md) |
| Suspicious PowerShell | [en](playbooks/en/suspicious-powershell.md) | [ru](playbooks/ru/suspicious-powershell.md) |
| Malicious file or hash | [en](playbooks/en/malicious-file.md) | [ru](playbooks/ru/malicious-file.md) |

## Known limits

- It reads exported files. It does not connect to a SIEM.
- The ATT&CK rules cover 14 techniques. No match does not mean that an alert is benign.
- Field names differ between products. If yours are not recognised, add them to `ALIASES` in [`alert.py`](src/soc_triage_kit/alert.py).
- In free text, a domain is recognised only with a two-letter or a common top-level domain. Names in URLs, e-mail addresses and domain fields are always recognised.
- An MD5 hash looks like any other 32-digit hex value, so some session IDs may be listed as MD5.
- A successful logon after failures is reported only when the events have readable times.

## Development

```bash
python -m pip install -e ".[dev]"
ruff check .
pytest
```

Test data must be synthetic: use documentation addresses (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and reserved names (`example.com`, `.example`). Never add real alerts, customer data or employer data.

## License

[MIT](LICENSE). MITRE ATT&CK® is a registered trademark of The MITRE Corporation. This project is not affiliated with MITRE, VirusTotal, AbuseIPDB, Splunk or Elastic.

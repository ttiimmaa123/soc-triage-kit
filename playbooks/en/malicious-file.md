# Playbook: malicious file or hash

ATT&CK: [T1204.002 Malicious File](https://attack.mitre.org/techniques/T1204/002/), [T1105 Ingress Tool Transfer](https://attack.mitre.org/techniques/T1105/)

**The question to answer:** did the file run?

## Check

1. **State.** Was the file blocked, quarantined or only detected? "Detected" does not mean "stopped".
2. **Execution.** Search for a process with this path or hash (Sysmon 1, Windows 4688, endpoint logs).
3. **Reputation.** Look up the hash. "Not found" is not "clean": a file built for one target has no history.
4. **Origin.** Browser, mail, USB drive, network share or another process?
5. **Signature and path.** Is it signed, by whom, and is the path normal for that program?
6. **Spread.** Search for the hash on other hosts.
7. **After it ran.** Look for child processes, connections, scheduled tasks, new services and Run keys.

## Decide

| What you see | Decision |
| --- | --- |
| The file ran and is malicious or unknown | True positive, escalate now |
| The file is malicious and was blocked before it ran | True positive with no impact. Find the origin |
| A known tool used by its owner, such as an admin utility | Benign. Confirm with the owner |
| A signed, common file and one weak detection | Likely false positive. Record the reason |

## Write down

Hash, path, host, user, origin, whether it ran, what the security tool did and where else the file was seen.

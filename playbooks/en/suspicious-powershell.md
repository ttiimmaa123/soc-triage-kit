# Playbook: suspicious PowerShell

ATT&CK: [T1059.001 PowerShell](https://attack.mitre.org/techniques/T1059/001/), [T1027.010 Command Obfuscation](https://attack.mitre.org/techniques/T1027/010/), [T1105 Ingress Tool Transfer](https://attack.mitre.org/techniques/T1105/)

**The question to answer:** what did the script do, and who started it?

## Check

1. **Decode.** `soc-triage note` decodes `-EncodedCommand` for you. Never run the script to see what it does.
2. **Parent process.** Word, Excel, Outlook or a browser starting PowerShell is a strong sign of trouble. A management agent is often normal.
3. **Content.** Look for downloads (`DownloadString`, `Invoke-WebRequest`), running text as code (`IEX`), hidden windows and changes to security tools.
4. **Script block log.** Windows event 4104 can show the code after decoding, if this logging is on.
5. **Network.** Did the host reach the address in the script? Was a file saved?
6. **Prevalence.** Search for the same command on other hosts. Hundreds of hosts at the same minute points to a deployment tool, but confirm it.

## Decide

| What you see | Decision |
| --- | --- |
| Started by an Office program, or it downloads and runs code | True positive, escalate now |
| Decoded content that you cannot explain | Escalate with the decoded text |
| A known management tool with a known script | Benign. Suggest a narrow exclusion |

## Write down

Host, user, parent process, the full command line, the decoded text, addresses contacted and files created.

# Playbook: password guessing

ATT&CK: [T1110 Brute Force](https://attack.mitre.org/techniques/T1110/), [T1078 Valid Accounts](https://attack.mitre.org/techniques/T1078/)

**The question to answer:** did any attempt succeed?

## Check

1. **Outcome.** Look for a successful logon from the same source during and after the failures: Windows 4624, `Accepted` in sshd logs, a successful VPN or web sign-in.
2. **Shape.** One account and many passwords is guessing. Many accounts with one or two attempts each is spraying. One account failing at regular intervals is often a service with an old password.
3. **Source.** Is it public or internal? An internal source needs more attention, because it may be a compromised host. Check who owns the address.
4. **Accounts.** Do they exist? Are any of them privileged? Were any locked out (Windows 4740)?
5. **Reach.** Search for the same source on other hosts over the last 24 hours.
6. **After a success.** Look at what the account did next: new processes, new accounts, group changes, logons to other hosts.

## Decide

| What you see | Decision |
| --- | --- |
| A success after the failures that the user cannot explain | True positive, escalate now |
| Failures from an internal host with no known reason | Escalate |
| Internet noise against an exposed service, no success | True positive with no impact. Report the exposed service |
| A service or a phone with an old password | Benign. Tell the owner |

## Write down

The source, the targeted accounts, the number of attempts, the first and last time, whether there was a success and how you checked.

# Playbook: reported phishing

ATT&CK: [T1566.001 Spearphishing Attachment](https://attack.mitre.org/techniques/T1566/001/), [T1566.002 Spearphishing Link](https://attack.mitre.org/techniques/T1566/002/)

**The question to answer:** did anyone click, open or enter a password?

## Check

1. **Sender.** Compare the From, Reply-To and Return-Path domains. Read the SPF, DKIM and DMARC results. A pass only proves which domain sent the mail, not that the mail is safe.
2. **Links.** Compare the visible text with the real address. Look up the domain, not the full URL: a URL can hold the recipient's personal token, and opening or submitting it can tell the sender that the mailbox is live.
3. **Attachments.** Look up the hash first. Uploading a file to a public service shares it with others, so do it only if your policy allows it.
4. **Recipients.** Search for the same sender, subject, domain and hash. Who else got it?
5. **Actions.** Check proxy and DNS logs for the domain, endpoint logs for the file, and sign-ins of anyone who clicked.

## Decide

| What you see | Decision |
| --- | --- |
| A password was entered or a file was opened | True positive, escalate now |
| Malicious mail, nobody acted on it | True positive. Ask for removal from all mailboxes and a block |
| Marketing mail or spam | False positive for phishing. Thank the person who reported it |
| An approved phishing simulation | Benign. Confirm with its owner |

## Write down

Sender, subject, time, defanged links, hashes, the number of recipients, who acted on it and what was done.

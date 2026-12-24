# Заметка по алерту: `Excessive Failed Logins Followed By Success`

**Предлагаемый приоритет: высокий**

Почему:

- После неудачных входов (7) с того же адреса был успешный вход (высокий)
- Пять или больше неудачных входов по SSH/PAM (средний)

## Сводка

- Исходный файл: `ssh_bruteforce_splunk.json`
- Событий: 8
- Период (UTC): 2026-01-15 02:14:00 - 2026-01-15 02:15:03
- Хосты: `web-01.corp.example`
- Пользователи: `deploy`, `backup`, `admin`, `root`
- Адреса источника: `203[.]0[.]113[.]45`

## Индикаторы

| Тип | Значение | Область | Где найден |
| --- | --- | --- | --- |
| ip | `203[.]0[.]113[.]45` | зарезервированный | `src`, `_raw` |
| domain | `web-01[.]corp[.]example` | зарезервированный | `host` |

## Репутация

Не проверялась. Запусти с `--enrich`, чтобы запросить VirusTotal и AbuseIPDB.

## MITRE ATT&CK

| Техника | Тактики | Что совпало |
| --- | --- | --- |
| [T1078](https://attack.mitre.org/techniques/T1078/) Valid Accounts | stealth, persistence, privilege-escalation, initial-access | `203.0.113.45 -> deploy` |
| [T1110](https://attack.mitre.org/techniques/T1110/) Brute Force | credential-access | `Failed password for deploy from 203.0.113.45 port 51006 ssh2` |

## Решение аналитика

- [ ] True positive
- [ ] Benign true positive (ожидаемая активность)
- [ ] False positive
- [ ] Передать на L2

Комментарий:

---

Создано soc-triage-kit 0.1.0, ATT&CK v20.2. Приоритет только подсказка, решение принимает аналитик.

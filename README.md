# openvps-login-audit

أداة بتقرا لوج الدخول بتاع السيرفر وبتلخّصه: كام محاولة فاشلة، من أنهي عناوين، وكام دخول ناجح لمين. ولو عنوان واحد عدّى حد المحاولات اللي تحدده، بتعتبره brute force وبتفشل بكود خروج 1. بايثون 3 بدون مكتبات.

Reads the server's auth log and summarizes it: how many SSH logins failed, from which addresses, and which logins succeeded and for whom. An address over the failure threshold is reported as brute force and the run fails with exit code 1. Pure Python 3, no dependencies.

## التثبيت / Install

```bash
git clone https://github.com/OpenVPS/openvps-login-audit.git
cd openvps-login-audit
```

## الاستخدام / Usage

```bash
# آخر 24 ساعة من auth.log
python3 login_audit.py /var/log/auth.log

# من journald
journalctl -u ssh --no-pager > /tmp/ssh.log && python3 login_audit.py /tmp/ssh.log

# حد أقل وتقارير JSON
python3 login_audit.py /var/log/auth.log --threshold 5 --json

# أكتر من لوج مع بعض
python3 login_audit.py /var/log/auth.log /var/log/auth.log.1
```

مثال مخرجات / Example output:

```text
failed: 15 from 2 addresses
accepted: 2

top addresses by failures
  203.0.113.9      12
  198.51.100.7     3

accepted logins
  2026-12-22T11:09:08Z  root         192.0.2.55       password
  2026-12-22T11:04:08Z  deploy       192.0.2.44       publickey

BRUTE FORCE (threshold 10)
  203.0.113.9      12 failures, 1 user, last 2026-12-22T10:57:08Z
                   tried: admin x12

FAILED: 1 address over 10 failures
```

## إيه اللي بيقراه / What it reads

- `Failed password for ... from IP`
- `Invalid user ... from IP`
- `Accepted publickey|password for USER from IP`
- `pam_unix(sshd:auth): authentication failure ... rhost=IP`
- `Disconnected from user ...`

اللوج ممكن يكون بصيغة syslog العادية (`Dec 22 10:00:00`) أو بصيغة journald بالتاريخ الكامل (`2026-12-22T10:00:00`).

The log can be plain syslog style (`Dec 22 10:00:00`) or journald style with a full date (`2026-12-22T10:00:00`).

## الخيارات / Options

- `--hours N`: يرجع كام ساعة لورا (الافتراضي 24) / how far back to look.
- `--threshold N`: عدد المحاولات اللي يعتبره brute force (الافتراضي 10) / failures that count as brute force.
- `--top N`: كام عنوان ودخول يعرض (الافتراضي 10) / how many rows to show.
- `--json`: مخرجات JSON / JSON output.

## أكواد الخروج / Exit codes

- `0`: مفيش عنوان عدّى الحد / no address over the threshold.
- `1`: فيه عنوان عدّى الحد / at least one address over it.
- `2`: ملف اللوج مش مقروء / a log file cannot be read.

## كل ساعة / Hourly from cron

```cron
0 * * * * cd /opt/openvps-login-audit && python3 login_audit.py /var/log/auth.log --threshold 10 --json
```

## ملاحظات / Notes

سطور syslog مفيش فيها سنة، فالأداة بتفترض السنة الحالية، ولو التاريخ طلع في المستقبل بأكتر من يوم بترجع سنة لورا، عشان اللوج اللي بيعدّي رأس السنة يتحسب صح. السطور اللي مش مفهومة بتتخطى من غير ما توقف الأداة.

Syslog lines carry no year, so the tool assumes the current one, and if that lands more than a day in the future it steps back a year, which keeps logs that cross New Year correct. Lines it does not understand are skipped without stopping the run.

العدادات بتتحسب على الوقت مش على عدد السطور في الملف، فلو قريت ملف قديم كله هيتفلتر على النافذة اللي تحددها.

Counts are computed over the time window, not the file, so reading an old log still measures only the window you ask for.

## الترخيص / License

MIT

# The Binnacle List

Updated 2026-12-03. What came through sick call, and what it means for the plan of the day.

sick-call triages; it isn't incident response. Credible signs of compromise in your own environment go to your IR plan, not this list.

## Confined to quarters (1): needs action

Being exploited, or working exploit code is public. Act inside the window.

| What | Rung | Window | Due | Exploited |
| --- | --- | --- | --- | --- |
| N-able (MailAssure): 1 CVE | 4 Exploited | 24 hours | 2026-11-23 (overdue) | CVE-2026-134624 |

## Light duty (7): patch by the due date (or your SLA, if sooner)

Nothing public yet, but internet-facing edge or remote-access gear gets a short window anyway. Due dates here are sick-call's defaults. If your contract SLA is shorter, it wins.

- WatchGuard (Dimension): 15 CVEs. 7 days, due 2026-11-26 (overdue)
- Ubiquiti Inc (UniFi Access Application): 7 CVEs. 7 days, due 2026-11-26 (overdue)
- [TeamViewer (Full Client, Host, Portable): 5 CVEs](https://www.teamviewer.com/en/resources/trust-center/security-bulletins/tv-2026-1015/). 72 hours, due 2026-12-06
- [TeamViewer (Remote Management - Backup): 1 CVE](https://www.teamviewer.com/en/resources/trust-center/security-bulletins/tv-2026-1016/). 72 hours, due 2026-12-06
- [Zyxel (GS1200-10v3 firmware, GS1200-5HPv3 firmware, GS1200-5v3 firmware and 3 more): 6 CVEs](https://www.zyxel.com/global/en/support/security-advisories/zyxel-security-advisory-for-multiple-vulnerabilities-in-gs1200v3-series-switches-12-01-2026). 7 days, due 2026-12-08
- Mikrotik (RouterOS): 1 CVE. 7 days, due 2026-12-08
- WatchGuard (Endpoint Security): 29 CVEs. 7 days, due 2026-12-09

## Escalated (0): in the last 7 days

None.

## On the list (59): watching

Deferred to the normal patch cycle and re-scored every day. Any one of them moves up the day a public PoC, working exploit code, or a KEV listing appears.

Rechecks due in the next 7 days: 9.

## Sick call commandos (5): the last 90 days

The vendors that keep turning up at sick call. Ranked by short-window bulletins (confined to quarters or light duty), then CVEs on CISA KEV, then total CVEs. SMB-relevant advisories only, counted by disclosure date. A bulletin that names several vendors counts once for each of them. Same rule for every vendor.

| Vendor | Bulletins | CVEs | Short-window | CVEs on KEV | Median days to KEV |
| --- | --- | --- | --- | --- | --- |
| WatchGuard | 12 | 90 | 12 | 0 | - |
| MikroTik | 9 | 16 | 9 | 3 | 5 |
| N-able | 7 | 30 | 6 | 2 | 1.5 |
| Fortinet | 9 | 123 | 6 | 1 | 0 |
| Zyxel | 6 | 12 | 6 | 0 | - |


## Cleared (26): this week

Deferral held: 16. Window passed: 10. Marked done: 0.

The full record, with every item's history, is in [watchlist.json](watchlist.json).

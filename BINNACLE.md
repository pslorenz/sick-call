# The Binnacle List

Updated 2026-12-13. What came through sick call, and what it means for the plan of the day.

sick-call triages; it isn't incident response. Credible signs of compromise in your own environment go to your IR plan, not this list.

## Confined to quarters (5): needs action

Being exploited, or working exploit code is public. Act inside the window.

| What | Rung | Window | Due | Exploited |
| --- | --- | --- | --- | --- |
| Microsoft release, 2026-12-07: 1 CVE | 4 Exploited | 24 hours | 2026-12-08 (overdue) | CVE-2026-145693 |
| Microsoft release, 2026-12-08: 1324 CVEs | 5 Mass targeting | now, hours not days | 2026-12-11 (overdue) | CVE-2026-142748 |
| Microsoft release, 2026-12-10: 2 CVEs | 4 Exploited | 24 hours | 2026-12-11 (overdue) | CVE-2026-105519 |
| Fortinet (FortiAnalyzer, FortiAnalyzer Cloud, FortiAuthenticator and 9 more): 17 CVEs | 4 Exploited | 24 hours | 2026-12-12 (overdue) | CVE-2026-147577 |
| Palo Alto Networks (Cloud NGFW, Idira PAM Self-Hosted, Idira Secrets Manager and 2 more): 12 CVEs | 4 Exploited | 24 hours | 2026-12-12 (overdue) | CVE-2026-0342 |

## Light duty (12): patch by the due date (or your SLA, if sooner)

Nothing public yet, but internet-facing edge or remote-access gear gets a short window anyway. Due dates here are sick-call's defaults. If your contract SLA is shorter, it wins.

- [TeamViewer (Full Client, Host, Portable): 5 CVEs](https://www.teamviewer.com/en/resources/trust-center/security-bulletins/tv-2026-1015/). 72 hours, due 2026-12-06 (overdue)
- [TeamViewer (Remote Management - Backup): 1 CVE](https://www.teamviewer.com/en/resources/trust-center/security-bulletins/tv-2026-1016/). 72 hours, due 2026-12-06 (overdue)
- [Zyxel (GS1200-10v3 firmware, GS1200-5HPv3 firmware, GS1200-5v3 firmware and 3 more): 6 CVEs](https://www.zyxel.com/global/en/support/security-advisories/zyxel-security-advisory-for-multiple-vulnerabilities-in-gs1200v3-series-switches-12-01-2026). 7 days, due 2026-12-08 (overdue)
- Mikrotik (RouterOS): 1 CVE. 7 days, due 2026-12-08 (overdue)
- WatchGuard (Endpoint Security): 29 CVEs. 7 days, due 2026-12-09 (overdue)
- [TeamViewer (Android TeamViewerSDK, Assist AR (Pilot), Assist AR Smartglasses and 14 more): 1 CVE](https://www.teamviewer.com/en/resources/trust-center/security-bulletins/tv-2026-1017/). 72 hours, due 2026-12-10 (overdue)
- N-able (N-central): 8 CVEs. 72 hours, due 2026-12-12 (overdue)
- WatchGuard (Fireware OS, System Manager): 46 CVEs. 7 days, due 2026-12-15
- Fortinet (FortiAnalyzer, FortiManager): 1 CVE. 7 days, due 2026-12-15
- [Zyxel (NR2101 firmware): 2 CVEs](https://www.zyxel.com/service-provider/global/en/end-of-life). 7 days, due 2026-12-15
- Citrix (EPA Clients, NetScaler ADC, NetScaler Console and 3 more): 16 CVEs. 7 days, due 2026-12-17
- Fortinet (FortiMail, FortiNDR, FortiRecorder and 1 more): 1 CVE. 7 days, due 2026-12-17

## Escalated (3): in the last 7 days

- Microsoft release, 2026-12-08: 1324 CVEs: now rung 5 (Mass targeting), now, hours not days, due 2026-12-11
- Fortinet (FortiAnalyzer, FortiAnalyzer Cloud, FortiAuthenticator and 9 more): 17 CVEs: now rung 4 (Exploited), 24 hours, due 2026-12-12
- Palo Alto Networks (Cloud NGFW, Idira PAM Self-Hosted, Idira Secrets Manager and 2 more): 12 CVEs: now rung 4 (Exploited), 24 hours, due 2026-12-12

## On the list (63): watching

Deferred to the normal patch cycle and re-scored every day. Any one of them moves up the day a public PoC, working exploit code, or a KEV listing appears.

Rechecks due in the next 7 days: 36.

## Sick call commandos (5): the last 90 days

The vendors that keep turning up at sick call. Ranked by short-window bulletins (confined to quarters or light duty), then CVEs on CISA KEV, then total CVEs. SMB-relevant advisories only, counted by disclosure date. A bulletin that names several vendors counts once for each of them. Same rule for every vendor.

| Vendor | Bulletins | CVEs | Short-window | CVEs on KEV | Median days to KEV |
| --- | --- | --- | --- | --- | --- |
| WatchGuard | 12 | 135 | 12 | 0 | - |
| Fortinet | 10 | 132 | 8 | 2 | 0.5 |
| MikroTik | 8 | 10 | 8 | 0 | - |
| Zyxel | 7 | 14 | 7 | 0 | - |
| TeamViewer | 6 | 21 | 6 | 0 | - |


## Cleared (10): this week

Deferral held: 9. Window passed: 1. Marked done: 0.

The full record, with every item's history, is in [watchlist.json](watchlist.json).

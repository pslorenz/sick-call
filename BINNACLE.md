# The Binnacle List

Updated 2026-12-22. What came through sick call, and what it means for the plan of the day.

sick-call triages; it isn't incident response. Credible signs of compromise in your own environment go to your IR plan, not this list.

## Confined to quarters (6): needs action

Being exploited, or working exploit code is public. Act inside the window.

| What | Rung | Window | Due | Exploited |
| --- | --- | --- | --- | --- |
| Microsoft release, 2026-12-07: 1 CVE | 4 Exploited | 24 hours | 2026-12-08 (overdue) | CVE-2026-145693 |
| Microsoft release, 2026-12-08: 1324 CVEs | 5 Mass targeting | now, hours not days | 2026-12-11 (overdue) | CVE-2026-142748, CVE-2026-145705 |
| Microsoft release, 2026-12-10: 2 CVEs | 4 Exploited | 24 hours | 2026-12-11 (overdue) | CVE-2026-105519 |
| Fortinet (FortiAnalyzer, FortiAnalyzer Cloud, FortiAuthenticator and 9 more): 17 CVEs | 4 Exploited | 24 hours | 2026-12-12 (overdue) | CVE-2026-142383, CVE-2026-147577 |
| Palo Alto Networks (Cloud NGFW, Idira PAM Self-Hosted, Idira Secrets Manager and 2 more): 12 CVEs | 4 Exploited | 24 hours | 2026-12-12 (overdue) | CVE-2026-0342 |
| Cisco (Secure Firewall Adaptive Security Appliance (ASA) Software, Secure Firewall Threat Defense (FTD) Software): 5 CVEs | 4 Exploited | 24 hours | 2026-12-17 (overdue) | CVE-2026-131524 |

## Light duty (13): patch by the due date (or your SLA, if sooner)

Nothing public yet, but internet-facing edge or remote-access gear gets a short window anyway. Due dates here are sick-call's defaults. If your contract SLA is shorter, it wins.

- WatchGuard (Fireware OS, System Manager): 46 CVEs. 7 days, due 2026-12-15 (overdue)
- Fortinet (FortiAnalyzer, FortiManager): 1 CVE. 7 days, due 2026-12-15 (overdue)
- [Zyxel (NR2101 firmware): 2 CVEs](https://www.zyxel.com/service-provider/global/en/end-of-life). 7 days, due 2026-12-15 (overdue)
- Citrix (EPA Clients, NetScaler ADC, NetScaler Console and 3 more): 16 CVEs. 7 days, due 2026-12-17 (overdue)
- Fortinet (FortiMail, FortiNDR, FortiRecorder and 1 more): 1 CVE. 7 days, due 2026-12-17 (overdue)
- N-able (N-central): 1 CVE. 72 hours, due 2026-12-18 (overdue)
- [TeamViewer (Full Client, Host, QuickSupport): 2 CVEs](https://www.teamviewer.com/en/resources/trust-center/security-bulletins/tv-2026-1019/). 72 hours, due 2026-12-18 (overdue)
- [Zyxel (GS1900-10HP firmware, GS1900-16 firmware, GS1900-24 firmware and 7 more): 1 CVE](https://www.zyxel.com/global/en/support/security-advisories/zyxel-security-advisory-for-buffer-overflow-vulnerability-in-the-zdp-attribute-processing-function-in-gs1900-series-switches-12-15-2026). 7 days, due 2026-12-22
- WatchGuard (Agent): 5 CVEs. 7 days, due 2026-12-23
- [SonicWall (Email Security): 3 CVEs](https://psirt.global.sonicwall.com/vuln-detail/SNWLID-2026-0023). 7 days, due 2026-12-23
- [SonicWall (SMA1000): 1 CVE](https://psirt.global.sonicwall.com/vuln-detail/SNWLID-2026-0024). 7 days, due 2026-12-24
- [TeamViewer (Full Client, Full Client v13.2, Full Client v14.7 and 5 more): 2 CVEs](https://www.teamviewer.com/en/resources/trust-center/security-bulletins/tv-2026-1020/). 72 hours, due 2026-12-25
- Ubiquiti Inc (UniFi Mobile Routers): 6 CVEs. 7 days, due 2026-12-28

## Escalated (0): in the last 7 days

None.

## On the list (70): watching

Deferred to the normal patch cycle and re-scored every day. Any one of them moves up the day a public PoC, working exploit code, or a KEV listing appears.

Rechecks due in the next 7 days: 7.

## Sick call commandos (5): the last 90 days

The vendors that keep turning up at sick call. Ranked by short-window bulletins (confined to quarters or light duty), then CVEs on CISA KEV, then total CVEs. SMB-relevant advisories only, counted by disclosure date. A bulletin that names several vendors counts once for each of them. Same rule for every vendor.

| Vendor | Bulletins | CVEs | Short-window | CVEs on KEV | Median days to KEV |
| --- | --- | --- | --- | --- | --- |
| WatchGuard | 13 | 140 | 13 | 0 | - |
| Fortinet | 9 | 131 | 8 | 3 | 1 |
| TeamViewer | 8 | 25 | 8 | 0 | - |
| Zyxel | 8 | 15 | 8 | 0 | - |
| N-able | 7 | 37 | 6 | 1 | 1 |


## Cleared (40): this week

Deferral held: 35. Window passed: 5. Marked done: 0.

The full record, with every item's history, is in [watchlist.json](watchlist.json).

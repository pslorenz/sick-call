# The Binnacle List

Updated 2026-12-17. What came through sick call, and what it means for the plan of the day.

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
| Cisco (Secure Firewall Adaptive Security Appliance (ASA) Software, Secure Firewall Threat Defense (FTD) Software): 5 CVEs | 4 Exploited | 24 hours | 2026-12-17 | CVE-2026-131524 |

## Light duty (12): patch by the due date (or your SLA, if sooner)

Nothing public yet, but internet-facing edge or remote-access gear gets a short window anyway. Due dates here are sick-call's defaults. If your contract SLA is shorter, it wins.

- [TeamViewer (Android TeamViewerSDK, Assist AR (Pilot), Assist AR Smartglasses and 14 more): 1 CVE](https://www.teamviewer.com/en/resources/trust-center/security-bulletins/tv-2026-1017/). 72 hours, due 2026-12-10 (overdue)
- N-able (N-central): 8 CVEs. 72 hours, due 2026-12-12 (overdue)
- WatchGuard (Fireware OS, System Manager): 46 CVEs. 7 days, due 2026-12-15 (overdue)
- Fortinet (FortiAnalyzer, FortiManager): 1 CVE. 7 days, due 2026-12-15 (overdue)
- [Zyxel (NR2101 firmware): 2 CVEs](https://www.zyxel.com/service-provider/global/en/end-of-life). 7 days, due 2026-12-15 (overdue)
- Citrix (EPA Clients, NetScaler ADC, NetScaler Console and 3 more): 16 CVEs. 7 days, due 2026-12-17
- Fortinet (FortiMail, FortiNDR, FortiRecorder and 1 more): 1 CVE. 7 days, due 2026-12-17
- N-able (N-central): 1 CVE. 72 hours, due 2026-12-18
- [TeamViewer (Full Client, Host, QuickSupport): 2 CVEs](https://www.teamviewer.com/en/resources/trust-center/security-bulletins/tv-2026-1019/). 72 hours, due 2026-12-18
- [Zyxel (GS1900-10HP firmware, GS1900-16 firmware, GS1900-24 firmware and 7 more): 1 CVE](https://www.zyxel.com/global/en/support/security-advisories/zyxel-security-advisory-for-buffer-overflow-vulnerability-in-the-zdp-attribute-processing-function-in-gs1900-series-switches-12-15-2026). 7 days, due 2026-12-22
- WatchGuard (Agent): 5 CVEs. 7 days, due 2026-12-23
- [SonicWall (Email Security): 3 CVEs](https://psirt.global.sonicwall.com/vuln-detail/SNWLID-2026-0023). 7 days, due 2026-12-23

## Escalated (3): in the last 7 days

- Microsoft release, 2026-12-08: 1324 CVEs: now rung 5 (Mass targeting), now, hours not days, due 2026-12-11
- Fortinet (FortiAnalyzer, FortiAnalyzer Cloud, FortiAuthenticator and 9 more): 17 CVEs: now rung 4 (Exploited), 24 hours, due 2026-12-12
- Palo Alto Networks (Cloud NGFW, Idira PAM Self-Hosted, Idira Secrets Manager and 2 more): 12 CVEs: now rung 4 (Exploited), 24 hours, due 2026-12-12

## On the list (96): watching

Deferred to the normal patch cycle and re-scored every day. Any one of them moves up the day a public PoC, working exploit code, or a KEV listing appears.

Rechecks due in the next 7 days: 40.

## Sick call commandos (5): the last 90 days

The vendors that keep turning up at sick call. Ranked by short-window bulletins (confined to quarters or light duty), then CVEs on CISA KEV, then total CVEs. SMB-relevant advisories only, counted by disclosure date. A bulletin that names several vendors counts once for each of them. Same rule for every vendor.

| Vendor | Bulletins | CVEs | Short-window | CVEs on KEV | Median days to KEV |
| --- | --- | --- | --- | --- | --- |
| WatchGuard | 13 | 140 | 13 | 0 | - |
| Fortinet | 10 | 132 | 8 | 3 | 1 |
| Zyxel | 8 | 15 | 8 | 0 | - |
| TeamViewer | 7 | 23 | 7 | 0 | - |
| N-able | 6 | 35 | 6 | 1 | 1 |


## Cleared (16): this week

Deferral held: 11. Window passed: 5. Marked done: 0.

The full record, with every item's history, is in [watchlist.json](watchlist.json).

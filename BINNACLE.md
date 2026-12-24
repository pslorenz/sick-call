# The Binnacle List

Updated 2026-12-24. What came through sick call, and what it means for the plan of the day.

sick-call triages; it isn't incident response. Credible signs of compromise in your own environment go to your IR plan, not this list.

## Confined to quarters (7): needs action

Being exploited, or working exploit code is public. Act inside the window.

| What | Rung | Window | Due | Exploited |
| --- | --- | --- | --- | --- |
| Microsoft release, 2026-12-08: 1324 CVEs | 5 Mass targeting | now, hours not days | 2026-12-11 (overdue) | CVE-2026-142748, CVE-2026-145705 |
| Microsoft release, 2026-12-10: 2 CVEs | 4 Exploited | 24 hours | 2026-12-11 (overdue) | CVE-2026-105519 |
| Fortinet (FortiAnalyzer, FortiAnalyzer Cloud, FortiAuthenticator and 9 more): 17 CVEs | 4 Exploited | 24 hours | 2026-12-12 (overdue) | CVE-2026-142383, CVE-2026-147577 |
| Palo Alto Networks (Cloud NGFW, Idira PAM Self-Hosted, Idira Secrets Manager and 2 more): 12 CVEs | 4 Exploited | 24 hours | 2026-12-12 (overdue) | CVE-2026-0342 |
| Cisco (Secure Firewall Adaptive Security Appliance (ASA) Software, Secure Firewall Threat Defense (FTD) Software): 5 CVEs | 4 Exploited | 24 hours | 2026-12-17 (overdue) | CVE-2026-131524 |
| Apple (HomePod, HomeView Software, Safari and 6 more): 4 CVEs | 4 Exploited | 24 hours | 2026-12-24 | CVE-2026-145459 |
| Ivanti (IT Service Management, IT Service Management (On-Prem), Virtual Traffic Manager): 6 CVEs | 3 Weaponized | 72 hours | 2026-12-27 | - |

## Light duty (10): patch by the due date (or your SLA, if sooner)

Nothing public yet, but internet-facing edge or remote-access gear gets a short window anyway. Due dates here are sick-call's defaults. If your contract SLA is shorter, it wins.

- Citrix (EPA Clients, NetScaler ADC, NetScaler Console and 3 more): 16 CVEs. 7 days, due 2026-12-17 (overdue)
- Fortinet (FortiMail, FortiNDR, FortiRecorder and 1 more): 1 CVE. 7 days, due 2026-12-17 (overdue)
- N-able (N-central): 1 CVE. 72 hours, due 2026-12-18 (overdue)
- [TeamViewer (Full Client, Host, QuickSupport): 2 CVEs](https://www.teamviewer.com/en/resources/trust-center/security-bulletins/tv-2026-1019/). 72 hours, due 2026-12-18 (overdue)
- [Zyxel (GS1900-10HP firmware, GS1900-16 firmware, GS1900-24 firmware and 7 more): 1 CVE](https://www.zyxel.com/global/en/support/security-advisories/zyxel-security-advisory-for-buffer-overflow-vulnerability-in-the-zdp-attribute-processing-function-in-gs1900-series-switches-12-15-2026). 7 days, due 2026-12-22 (overdue)
- WatchGuard (Agent): 5 CVEs. 7 days, due 2026-12-23 (overdue)
- [SonicWall (Email Security): 3 CVEs](https://psirt.global.sonicwall.com/vuln-detail/SNWLID-2026-0023). 7 days, due 2026-12-23 (overdue)
- [SonicWall (SMA1000): 1 CVE](https://psirt.global.sonicwall.com/vuln-detail/SNWLID-2026-0024). 7 days, due 2026-12-24
- [TeamViewer (Full Client, Full Client v13.2, Full Client v14.7 and 5 more): 2 CVEs](https://www.teamviewer.com/en/resources/trust-center/security-bulletins/tv-2026-1020/). 72 hours, due 2026-12-25
- Ubiquiti Inc (UniFi Mobile Routers): 6 CVEs. 7 days, due 2026-12-28

## Escalated (2): in the last 7 days

- Ivanti (IT Service Management, IT Service Management (On-Prem), Virtual Traffic Manager): 6 CVEs: now rung 3 (Weaponized), 72 hours, due 2026-12-27
- Apple (HomePod, HomeView Software, Safari and 6 more): 4 CVEs: now rung 4 (Exploited), 24 hours, due 2026-12-24

## On the list (65): watching

Deferred to the normal patch cycle and re-scored every day. Any one of them moves up the day a public PoC, working exploit code, or a KEV listing appears.

Rechecks due in the next 7 days: 5.

## Sick call commandos (5): the last 90 days

The vendors that keep turning up at sick call. Ranked by short-window bulletins (confined to quarters or light duty), then CVEs on CISA KEV, then total CVEs. SMB-relevant advisories only, counted by disclosure date. A bulletin that names several vendors counts once for each of them. Same rule for every vendor.

| Vendor | Bulletins | CVEs | Short-window | CVEs on KEV | Median days to KEV |
| --- | --- | --- | --- | --- | --- |
| WatchGuard | 12 | 139 | 12 | 0 | - |
| Fortinet | 9 | 131 | 8 | 3 | 1 |
| TeamViewer | 8 | 25 | 8 | 0 | - |
| Zyxel | 8 | 15 | 8 | 0 | - |
| N-able | 8 | 39 | 6 | 1 | 1 |


## Cleared (46): this week

Deferral held: 39. Window passed: 7. Marked done: 0.

The full record, with every item's history, is in [watchlist.json](watchlist.json).

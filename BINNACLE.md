# The Binnacle List

Updated 2026-12-31. What came through sick call, and what it means for the plan of the day.

sick-call triages; it isn't incident response. Credible signs of compromise in your own environment go to your IR plan, not this list.

## Confined to quarters (4): needs action

Being exploited, or working exploit code is public. Act inside the window.

| What | Rung | Window | Due | Exploited |
| --- | --- | --- | --- | --- |
| Cisco (Secure Firewall Adaptive Security Appliance (ASA) Software, Secure Firewall Threat Defense (FTD) Software): 5 CVEs | 4 Exploited | 24 hours | 2026-12-17 (overdue) | CVE-2026-131524 |
| Apple (HomePod, HomeView Software, Safari and 6 more): 4 CVEs | 4 Exploited | 24 hours | 2026-12-24 (overdue) | CVE-2026-145459 |
| Ivanti (IT Service Management, IT Service Management (On-Prem), Virtual Traffic Manager): 6 CVEs | 3 Weaponized | 72 hours | 2026-12-27 (overdue) | - |
| [SonicWall (SMA1000): 1 CVE](https://psirt.global.sonicwall.com/vuln-detail/SNWLID-2026-0024) | 4 Exploited | 24 hours | 2026-12-29 (overdue) | CVE-2026-152654 |

## Light duty (3): patch by the due date (or your SLA, if sooner)

Nothing public yet, but internet-facing edge or remote-access gear gets a short window anyway. Due dates here are sick-call's defaults. If your contract SLA is shorter, it wins.

- [TeamViewer (Full Client, Full Client v13.2, Full Client v14.7 and 5 more): 2 CVEs](https://www.teamviewer.com/en/resources/trust-center/security-bulletins/tv-2026-1020/). 72 hours, due 2026-12-25 (overdue)
- Ubiquiti Inc (UniFi Mobile Routers): 6 CVEs. 7 days, due 2026-12-28 (overdue)
- Ubiquiti Inc (Cloud Gateways, Cloud Keys, Dream Machines and 10 more): 10 CVEs. 7 days, due 2027-01-06

## Escalated (2): in the last 7 days

- Ivanti (IT Service Management, IT Service Management (On-Prem), Virtual Traffic Manager): 6 CVEs: now rung 3 (Weaponized), 72 hours, due 2026-12-27
- [SonicWall (SMA1000): 1 CVE](https://psirt.global.sonicwall.com/vuln-detail/SNWLID-2026-0024): now rung 4 (Exploited), 24 hours, due 2026-12-29

## On the list (63): watching

Deferred to the normal patch cycle and re-scored every day. Any one of them moves up the day a public PoC, working exploit code, or a KEV listing appears.

Rechecks due in the next 7 days: 14.

## Sick call commandos (5): the last 90 days

The vendors that keep turning up at sick call. Ranked by short-window bulletins (confined to quarters or light duty), then CVEs on CISA KEV, then total CVEs. SMB-relevant advisories only, counted by disclosure date. A bulletin that names several vendors counts once for each of them. Same rule for every vendor.

| Vendor | Bulletins | CVEs | Short-window | CVEs on KEV | Median days to KEV |
| --- | --- | --- | --- | --- | --- |
| WatchGuard | 8 | 120 | 8 | 0 | - |
| Zyxel | 8 | 15 | 8 | 0 | - |
| Fortinet | 8 | 130 | 7 | 2 | 4 |
| TeamViewer | 7 | 20 | 7 | 0 | - |
| SonicWall | 6 | 19 | 6 | 2 | 5.5 |


## Cleared (19): this week

Deferral held: 8. Window passed: 11. Marked done: 0.

The full record, with every item's history, is in [watchlist.json](watchlist.json).

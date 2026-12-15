# OilAlpha and GuardZoo: Houthi-aligned Android espionage infrastructure, 2022–2026

Technical report · Version 1.0.0 · 15 December 2026 · TLP:CLEAR · Observations of 11 December 2026, follow-up and passive DNS history of 12 December 2026, full re-check of 13 December 2026, 2024–2026 activity from VirusTotal of 14 December 2026
Author: Mijlad Al-Subaie ([@Al7lhh223](https://x.com/Al7lhh223)) · [العربية](report.ar.md) · [Repository](../README.md)

## 1. Summary

Both command-and-control (C2) hostnames that Lookout published for the GuardZoo surveillanceware in July 2024 still resolved on 11 December 2026. They pointed to `78.137.67.222`, a residential ADSL address on YemenNet, the network of Yemen's Public Telecommunication Corporation (PTC). Keeping a No-IP hostname alive needs a confirmation every 30 days or a paid plan, so the account behind the GuardZoo hostnames was still being maintained 29 months after public disclosure. This research reported both hostnames to No-IP, which suspended the account 12.2 hours after the report; on 12 December both answered `0.0.0.0`.

OilAlpha's published infrastructure tells a different story. Of the 51 domains Recorded Future attributed to the group in 2023 and 2024, 47 still exist but answer `0.0.0.0` with TTL 360, 3 have no record and the one phishing domain no longer exists. The GuardZoo hostnames gave exactly the same `0.0.0.0`, TTL 360 answer once No-IP suspended their account, so the 47 OilAlpha records were most likely suspended by No-IP as well. FalconFeeds counted 47 of 51 historical OilAlpha domains as live in its report of 29 September 2026, very likely the same set, so the change most likely followed that disclosure; VirusTotal's history places it between 2 and 8 October 2026 (section 6.4).

The 52 previously published dynamic-DNS hostnames used by the two clusters sit on zones operated by No-IP. A single abuse report was enough to disable the two GuardZoo hostnames that still worked.

Passive DNS history adds three findings (section 5.5). From 20 September to 10 October 2024, three of the hostnames Recorded Future had published two months earlier pointed to one DigitalOcean server, `142.93.238.243`, which is absent from the cited public reports. OilAlpha's French addresses were exits of IPjetable, a commercial VPN service, not rented servers, and on 19 May 2023 one of its hostnames pointed for several hours to a YemenNet broadband line instead of a VPN exit. No address was shared by the two clusters in the data available.

Section 6 follows OilAlpha after its last public report. VirusTotal holds six SpyNote/SpyMax builds absent from the cited public reports, from November 2024 to February 2026. One of them is the KSrelief "Inquiry" app (`الاستعلام KSR.apk`) that Yemeni researchers warned about in May 2026; VirusTotal saw it eleven weeks earlier. OilAlpha kept its published hostnames until October 2026, moving them between DigitalOcean servers and, for a year, VPN-like exits; both 2026 builds call `167.71.7.125`. Fourteen hostnames absent from the cited public reports sat on the same servers, among them six added in May 2026 and one on 18 August, as FalconFeeds described. Everything, published and new, was null-routed between 2 and 8 October 2026.

**Bottom line.** Keep blocking and alerting on `wwwgoogl.zapto.org` and `somrasdc.ddns.net`: they no longer resolve, but a lookup still points to an infected device. Block the 51 published OilAlpha domains and the 14 new ones, since suspended or deleted hostnames can come back, and alert on the nine package names of the known builds. Watch for the GuardZoo operator moving to new No-IP hostnames, and treat any lookup of an unfamiliar No-IP hostname from a phone used by humanitarian, media or military staff in the region as worth investigating.

## 2. Scope, sources and method

### 2.1 Sources

| Source | What it provides |
| --- | --- |
| [Recorded Future, May 2023](https://www.recordedfuture.com/research/oilalpha-likely-pro-houthi-group-targeting-arabian-peninsula) ([PDF](https://assets.recordedfuture.com/insikt-report-pdfs/2023/cta-2023-0516.pdf)) | First OilAlpha report: 32 C2 domains, 13 IP addresses, 21 hashes, 20 lure file names, ATT&CK techniques |
| [Recorded Future, July 2024](https://www.recordedfuture.com/research/oilalpha-spyware-used-to-target-humanitarian-aid-groups) ([PDF](https://assets.recordedfuture.com/insikt-report-pdfs/2024/cta-2024-0709.pdf)) | Second wave: 18 C2 domains, 1 phishing domain, 6 IP addresses, 3 hashes |
| [Lookout, 9 July 2024](https://www.lookout.com/threat-intelligence/guardzoo-houthi-android-surveillanceware) | GuardZoo: 2 C2 domains, 21 hashes, C2 certificate, capabilities |
| [FalconFeeds, 29 September 2026](https://www.einpresswire.com/article/946063591/falconfeeds-io-confirms-pro-houthi-espionage-group-oilalpha-is-active-in-2026) | OilAlpha in 2026: infrastructure counts, the KSrelief lure, timeline. The full report is not public |
| [guardzoo-early-evidence](https://github.com/screem500/guardzoo-early-evidence) | January 2022 field evidence of a trojanized AlpineQuest app talking to `somrasdc.ddns.net` |
| [mnemonic passive DNS](https://api.mnemonic.no/pdns/v3/) | Historical answers for the hostnames and reverse lookups of the addresses, queried 12 December 2026 |
| [RIPE Database history](https://rest.db.ripe.net/) | Earlier versions of the French netblocks, showing the holder when OilAlpha used them |
| [Shodan InternetDB](https://internetdb.shodan.io/) | Open ports seen on the last GuardZoo address and the 2024 DigitalOcean server |
| [VirusTotal](https://www.virustotal.com/) | File reports, sandbox behaviour, relations and DNS resolution history of the 2024 hostnames and the samples found, read 14 December 2026 with the author's own API key |
| [Koodous](https://koodous.com/) | App labels of the six new builds |
| [No-IP ticket 1079991 evidence](../takedowns/evidence/README.md) | Provider's own account-suspension confirmation, report/response timestamps and screenshot integrity hash |
| [Yemen Window](https://www.yemen-window.com/news/219668) and [Aden News](https://adennews.net/174761), 10 May 2026 | The public warning about the KSrelief "Inquiry" app |

### 2.2 Collection

- **DNS.** Every domain was resolved through the Google Public DNS JSON API, which does not filter malicious domains. Collection ran in two windows on 11 December 2026: 01:30–02:00 UTC and 02:20–02:35 UTC. The two GuardZoo hostnames were resolved at 01:32 UTC and again at 03:13 UTC; the repeat query carried a unique `random_padding` parameter so that no cached copy could be returned.
- **Follow-up.** On 12 December 2026 at 01:51 UTC, after the No-IP report, the two GuardZoo hostnames and three OilAlpha hostnames (`ksrversion.ddns.net`, `hilan77112.ddns.net`, `golom.dynns.com`) were resolved again, each with a unique `random_padding` value.
- **Re-check.** On 13 December 2026 between 20:58 and 21:04 UTC, all 53 tracked hostnames and the 32 naming-pattern candidates were resolved again through Google Public DNS, each with a unique `random_padding` value. Nothing had changed.
- **Controls.** A random label (`qz7k4w9x2m8v-control-test`) was resolved under each of the nine DDNS zones. Every control returned NOERROR with an empty answer and an SOA naming `nf1.no-ip.com` and `hostmaster.no-ip.com`. This shows that a `0.0.0.0` answer is a stored record, not a default, and identifies the operator of each zone.
- **Registration.** RIPE and ARIN RDAP were queried for all 22 IP addresses. The data reflects registration on 11 December 2026, which may differ from the holder at the time of use.
- **Passive DNS and history.** On 12 December 2026 between 01:51 and 02:30 UTC, 16 hostnames were looked up in mnemonic's public passive DNS API, and 13 addresses were looked up in reverse. Earlier versions of the French netblocks were read from the RIPE Database versions API. The 14 addresses this added were checked in RDAP the same day; addresses inside an already-checked netblock take that netblock's record. 32 naming-pattern candidates were resolved through Google Public DNS in the same window.
- **VirusTotal.** On 14 December 2026, `tools/vt_hunt.py` read, for each of the 18 hostnames of Recorded Future's 2024 list, the files that contacted it, the files that contain it and its DNS resolution history, then the same for every address a hostname used on or after 1 December 2025 (`152.42.137.44`, `167.71.7.125`, `159.223.213.115`). For the samples found it read the file report, the sandbox behaviour summary and the relations a free key allows. Names of other tenants of the same addresses are counted, not published. ARIN RDAP was queried for the new addresses the same day.
- **DNS check of the new hostnames.** On 14 December 2026 between 20:01 and 20:04 UTC, the 14 new hostnames, one lead and a control label in each of the five new zones were resolved through Google Public DNS with a unique `random_padding` value each.
- **No contact.** No connection was made to any resolved address, C2 panel or sample, and no sample was downloaded. Nothing in this report depends on interacting with actor infrastructure.

Raw results: [`observations/dns_2026-12-11.csv`](../observations/dns_2026-12-11.csv), [`observations/dns_zone_controls_2026-12-11.csv`](../observations/dns_zone_controls_2026-12-11.csv), [`observations/rdap_2026-12-11.csv`](../observations/rdap_2026-12-11.csv), [`observations/dns_2026-12-12_followup.csv`](../observations/dns_2026-12-12_followup.csv), [`observations/pdns_mnemonic_2026-12-12.csv`](../observations/pdns_mnemonic_2026-12-12.csv), [`observations/pdns_reverse_2026-12-12.csv`](../observations/pdns_reverse_2026-12-12.csv), [`observations/ripe_history_2026-12-12.csv`](../observations/ripe_history_2026-12-12.csv), [`observations/internetdb_2026-12-12.csv`](../observations/internetdb_2026-12-12.csv), [`observations/candidates_2026-12-12.csv`](../observations/candidates_2026-12-12.csv), [`observations/dns_2026-12-13_recheck.csv`](../observations/dns_2026-12-13_recheck.csv), [`observations/vt_resolutions_2026-12-14.csv`](../observations/vt_resolutions_2026-12-14.csv), [`observations/vt_servers_2026-12-14.csv`](../observations/vt_servers_2026-12-14.csv), [`observations/vt_samples_2026-12-14.csv`](../observations/vt_samples_2026-12-14.csv), [`observations/vt_dropped_modules_2026-12-14.csv`](../observations/vt_dropped_modules_2026-12-14.csv), [`observations/dns_2026-12-14.csv`](../observations/dns_2026-12-14.csv), [`observations/dns_zone_controls_2026-12-14.csv`](../observations/dns_zone_controls_2026-12-14.csv).

### 2.3 Confidence

- **High:** direct observation or several independent sources, with little room for another explanation.
- **Moderate:** credible evidence that still leaves plausible alternatives.
- **Low:** limited or indirect evidence.

## 3. Background

### 3.1 OilAlpha

Recorded Future named OilAlpha in May 2023, merging two clusters it had tracked as TAG-41 and TAG-62. It assessed the group as likely pro-Houthi, based mainly on its near-exclusive use of PTC infrastructure. OilAlpha sends Android packages over WhatsApp, posing as aid organisations and Saudi entities, and installs the commodity SpyNote and SpyMax remote access trojans. In July 2024 Recorded Future reported a new wave aimed at staff of the Norwegian Refugee Council, CARE International and KSrelief, together with a credential phishing portal at `kssnew.online`.

FalconFeeds reported in September 2026 that the group remained active. It found two new SpyMax/SpyNote-based samples, live C2 servers through at least August 2026 and a WhatsApp lure that impersonated KSrelief in May 2026. Its press release gives these counts: 47 of 51 historical domains resolving to two DigitalOcean servers, and 28 domains tracked with per-indicator confidence. The KSrelief lure had been made public on 10 May 2026 by the Yemeni researcher Fahmi al-Bahith, whose warning Yemen Window and Aden News carried.

### 3.2 GuardZoo

Lookout disclosed GuardZoo on 9 July 2024 and attributed it to a Houthi-aligned actor. GuardZoo is built on the leaked Dendroid RAT. It targets military personnel, with most victims in Yemen and others in Saudi Arabia, Egypt, Oman, the UAE, Qatar and Turkey. Lookout counted more than 450 victim IP addresses. The malware collects photos, documents and GPS files (KMZ, WPT, RTE, TRK), uploads metadata for every file on the device and accepts more than 60 commands. Its C2 is an ASP.NET application behind HTTPS with a self-signed certificate. Lookout dates the campaign to about October 2019 and its own discovery to October 2022.

### 3.3 Field evidence from January 2022

The guardzoo-early-evidence repository documents a January 2022 case in which a trojanized AlpineQuest mapping app ("Alpin Quest Pro2022") reached a target over WhatsApp Business and Telegram from a Yemeni number. The sample contacted `somrasdc.ddns.net`, later published by Lookout as GuardZoo's backup C2. The repository also lists two YemenNet addresses, `134.35.5.242` and `134.35.9.243`, taken from VirusTotal relations without a date; passive DNS places the first on 10 October 2023 (section 5.5). The case predates Lookout's discovery by about nine months. The original APK was not retained, so the link rests on the hostname and on Lookout's published samples. The attribution to a Houthi-aligned actor remains Lookout's; the field evidence corroborates it.

## 4. Timeline

![Timeline of GuardZoo and OilAlpha](img/timeline.en.svg)

| Date | Cluster | Event | Source |
| --- | --- | --- | --- |
| 11 Dec 2026 | GuardZoo | Reported to No-IP; account suspended 12.2 hours after the report (ticket 1079991) | This report, No-IP |
| 11 Dec 2026 | GuardZoo | Both C2 hostnames resolve to a YemenNet ADSL address | This report |
| 14 Dec 2026 | OilAlpha | 14 newly documented hostnames and six previously unreported builds; all hostnames null-routed | This report, VirusTotal |
| 11 Dec 2026 | OilAlpha | 47 domains answer `0.0.0.0`, 3 have no record, phishing domain gone | This report |
| 2–8 Oct 2026 | OilAlpha | Published and new hostnames switched to `0.0.0.0` | VirusTotal, this report |
| 29 Sep 2026 | OilAlpha | FalconFeeds publishes its 2026 report | FalconFeeds |
| Sep 2026 | OilAlpha | 44 published hostnames on `159.223.213.115` and `167.71.7.125` | VirusTotal, this report |
| 18 Aug 2026 | OilAlpha | Most recent hostname added; `wineversion.pointto.us` on `167.71.7.125` the same day | FalconFeeds; VirusTotal |
| 10–19 May 2026 | OilAlpha | Six new hostnames on `167.71.7.125` | VirusTotal, this report |
| 10 May 2026 | OilAlpha | Public warning about the KSrelief "Inquiry" app (`الاستعلام_KSR_.apk`) | Yemen Window, Aden News |
| May 2026 | OilAlpha | KSrelief-themed WhatsApp lure titled "استعلام" (inquiry); six new hostnames | FalconFeeds |
| 20–22 Feb 2026 | OilAlpha | Two new builds reach VirusTotal, both calling `167.71.7.125`; one is the "Inquiry" app | VirusTotal, this report |
| Dec 2025 to Feb 2026 | OilAlpha | Entire 2024 hostname set re-pointed to a new server; first 2026 sample two weeks later | FalconFeeds |
| Nov 2025 | OilAlpha | Published hostnames on `152.42.137.44` and `167.71.7.125` | VirusTotal, this report |
| Dec 2024–Oct 2025 | OilAlpha | Hostnames hop between short-lived VPN-like exits | VirusTotal, RDAP |
| Nov 2024–Jun 2025 | OilAlpha | Four previously unreported builds call 2024 hostnames | VirusTotal, this report |
| 20 Sep–10 Oct 2024 | OilAlpha | Three 2024 hostnames on one DigitalOcean server, `142.93.238.243` (used April 2024 to June 2025) | Passive DNS, VirusTotal, this report |
| 9 Jul 2024 | GuardZoo | Lookout publishes GuardZoo and its two C2 hostnames | Lookout |
| Jun–Jul 2024 | OilAlpha | New wave with NRC, CARE and KSrelief lures | Recorded Future |
| 19–20 May 2023 | OilAlpha | `hilan77112.ddns.net` points to a YemenNet line between VPN exits | Passive DNS, this report |
| 16 May 2023 | OilAlpha | Recorded Future names OilAlpha | Recorded Future |
| Mar–Oct 2023 | GuardZoo | Both C2 hostnames rotate across seven YemenNet addresses | Passive DNS, this report |
| Oct 2022 | GuardZoo | Lookout discovers GuardZoo | Lookout |
| Apr–May 2022 | OilAlpha | First tracked as TAG-41 and TAG-62 | Recorded Future, The Hacker News |
| Jan 2022 | GuardZoo | Field evidence: trojanized AlpineQuest contacting `somrasdc.ddns.net` | guardzoo-early-evidence |
| Oct 2019 | GuardZoo | Campaign activity begins | Lookout |

## 5. Infrastructure on 11 and 12 December 2026

![Infrastructure status on 11 December 2026](img/infrastructure.en.svg)

### 5.1 GuardZoo: live until reported

| Hostname | 11 Dec, 01:32 and 03:13 UTC | 12 Dec, 01:51 UTC | 13 Dec, 20:58 UTC |
| --- | --- | --- | --- |
| `wwwgoogl.zapto.org` | `78.137.67.222`, TTL 60 | `0.0.0.0`, TTL 360 | `0.0.0.0`, TTL 360 |
| `somrasdc.ddns.net` | `78.137.67.222`, TTL 60 | `0.0.0.0`, TTL 360 | `0.0.0.0`, TTL 360 |

RIPE registers `78.137.67.222` in `78.137.64.0/21`, netname `YEMEN-NET-ADSL-POOL26_1`, with the remark "Public Telecommunication Corporation". It is a dynamic residential address.

No-IP removes free hostnames from DNS unless they are confirmed every 30 days, and only paid plans skip that step. Both hostnames still existed 29 months after Lookout published them, so their account was being confirmed every month or paid for. Both pointed to an address in a Yemeni residential ADSL pool, the pattern an update client running on a home connection in Yemen produces.

This research reported both hostnames to No-IP on 11 December 2026 at 03:00 UTC (ticket 1079991). At 15:09 UTC No-IP replied that the offending account(s) had been suspended. By 12 December 01:51 UTC both hostnames answered `0.0.0.0` with TTL 360, and they still did on 13 December at 20:58 UTC.

- **Assessment (high confidence):** both GuardZoo C2 hostnames resolved to a YemenNet ADSL address on 11 December 2026.
- **Assessment (moderate confidence):** until the suspension, the operator maintained the No-IP account behind them. Alternatives: a paid account with an update client left running on a forgotten machine, or a re-registration by someone else after the hostnames expired. The Yemeni residential address makes a researcher sinkhole unlikely.
- **Assessment (high confidence):** No-IP suspended the account on 11 December 2026 after this report, as its abuse team confirmed and as DNS showed on 12 December.
- **Not assessed:** whether a C2 service answered on `78.137.67.222`. This work did not connect to it.

### 5.2 OilAlpha: suspended after disclosure

| Set | Domains | Answer `0.0.0.0` | No record | NXDOMAIN |
| --- | --- | --- | --- | --- |
| Recorded Future 2023 | 32 | 29 | 3 | 0 |
| Recorded Future 2024, C2 | 18 | 18 | 0 | 0 |
| Recorded Future 2024, phishing | 1 | 0 | 0 | 1 |
| **Total** | **51** | **47** | **3** | **1** |

The three hostnames with no record are `you7788mtnq.ddns.net`, `bobkkfoundationyemen2022.ddns.net` and `saaoff33993homhl.ddns.net`. They answer exactly like the random control labels, which is how No-IP presents a hostname that has expired or been deleted. The 47 others are stored records with the null address `0.0.0.0` (TTL 360).

FalconFeeds' press release says 47 of 51 historical OilAlpha domains resolved to two DigitalOcean servers. Its 51 and the 51 public domains are very likely the same set, and the split, 47 kept and 4 not, is identical. The simplest reading is that the 47 live records were switched to `0.0.0.0` after the disclosure on 29 September 2026.

The GuardZoo takedown shows who most likely made that change. Before the suspension, the GuardZoo records answered with a routable address and TTL 60. After it, they answered `0.0.0.0` with TTL 360, exactly the answer the 47 OilAlpha records give. An operator could set the same values to park the hostnames, but the match with No-IP's own suspension response makes that the less likely reading. The 47 records most likely belong to accounts No-IP suspended after the September 2026 publicity. Three sampled OilAlpha records were unchanged on 12 December, and all 50 on 13 December.

- **Assessment (high confidence):** on 11 December 2026, 47 OilAlpha domains answered `0.0.0.0`, 3 had no record and the phishing domain did not exist.
- **Assessment (moderate confidence):** the 47 null-routed domains are the 47 that FalconFeeds saw resolving before its September 2026 report. FalconFeeds did not publish which domains it counted.
- **Assessment (moderate confidence):** No-IP, not the operator, null-routed the 47 OilAlpha records.

Section 6.4 dates the change: in VirusTotal's history the switch to `0.0.0.0` falls between 2 and 8 October 2026, and it also reached 14 hostnames absent from the cited public reports.

### 5.3 One DDNS provider for both clusters

The nine zones used by the 52 previously published dynamic-DNS hostnames all return the No-IP SOA: `ddns.net`, `ddns.me`, `access.ly`, `mypsx.net`, `dynns.com`, `zapto.org`, `sytes.net`, `serveftp.com` and `servegame.com`. No-IP's abuse channel ([abuse@no-ip.com](https://www.noip.com/support/knowledgebase/how-do-i-report-abuse)) can act on all 66 C2 hostnames documented here: the 52 published names use those nine zones, and the 14 additional names also sit on No-IP-operated zones. It acted on the two live GuardZoo hostnames 12.2 hours after the report (section 12).

- **Assessment (high confidence):** all 52 previously published dynamic-DNS hostnames are on zones operated by No-IP; the 14 additional C2 hostnames are also on No-IP zones.

### 5.4 Hosting over time

| Period | Cluster | C2 hosting | Source |
| --- | --- | --- | --- |
| Undated | GuardZoo | Two YemenNet broadband addresses in `134.35.0.0/21` and `134.35.8.0/21`, from VirusTotal relations | guardzoo-early-evidence, RIPE |
| 2022–2023 | OilAlpha | 12 addresses in the YemenNet `PTC-YEMENNET-BROAD-POOL03016` series, 10 of them in the same two /21 pools as GuardZoo; one in `YEMEN-NET-ADSL-POOL14` | Recorded Future 2023, RIPE |
| Mar–Oct 2023 | GuardZoo | Seven YemenNet addresses, all in `134.35.0.0/21` and `134.35.8.0/21` | Passive DNS |
| May–Dec 2023 | OilAlpha | `hilan77112.ddns.net`: six IPjetable VPN exits in France and, for several hours on 19 May, one YemenNet line | Passive DNS, RIPE history |
| 2024 | OilAlpha | DigitalOcean (2), IPjetable VPN exits in France (2, registered to IELO-LIAZO since May 2025), shared Hostinger hosting in the Netherlands (1, the phishing site), YemenNet (1) | Recorded Future 2024, RIPE, ARIN, passive DNS |
| Apr 2024–Jun 2025 | OilAlpha | One DigitalOcean server, `142.93.238.243`: 16 hostnames, C2 of three builds | Passive DNS, VirusTotal |
| May 2024–Oct 2025 | OilAlpha | 18 short-lived VPN-like exits (Voxility, M247, DataPacket), and DigitalOcean `161.35.64.174` (2025) | VirusTotal, RDAP |
| Nov 2025–Jun 2026 | OilAlpha | DigitalOcean `152.42.137.44` | VirusTotal |
| Nov 2025–Oct 2026 | OilAlpha | DigitalOcean `167.71.7.125`, C2 of both 2026 builds | VirusTotal |
| Sep–Oct 2026 | OilAlpha | DigitalOcean `159.223.213.115`; with `167.71.7.125`, the two servers FalconFeeds counted | VirusTotal, FalconFeeds |
| Dec 2026 | GuardZoo | YemenNet ADSL pool `78.137.64.0/21` | This report |

OilAlpha's C2 moved from residential lines and VPN exits to rented servers. In 2022 and 2023 its hostnames pointed to YemenNet lines and to the exits of a commercial VPN. Recorded Future's July 2024 list already includes two DigitalOcean addresses, a third DigitalOcean server carried its hostnames from April 2024 to June 2025, and from November 2025 they sat on DigitalOcean again (section 6.2). GuardZoo never moved off residential YemenNet lines.

### 5.5 Passive DNS history

Passive DNS keeps the answers that sensors saw for a name in the past. The public mnemonic API held records for 4 of the 11 OilAlpha hostnames checked, for the phishing domain and for both GuardZoo hostnames.

**A DigitalOcean server nobody published.** `nrcversion.ddns.net` pointed to `142.93.238.243` on 20 September 2024, `carversion.ddns.net` on 26 September and `euseus.dynns.com` on 10 October. All three are in Recorded Future's July 2024 list, so OilAlpha kept using published hostnames after the report and moved them onto one server. A reverse lookup shows 12 unrelated names on the same address between 2019 and March 2024, so the address is a historical indicator only. The two DigitalOcean addresses that Recorded Future published show no OilAlpha name in passive DNS; VirusTotal shows `ho1hm2.ddns.net` and `ho2hm1.ddns.net` on both in May to July 2024.
- **Assessment (high confidence):** OilAlpha used `142.93.238.243` for C2 from at least 20 September to 10 October 2024. VirusTotal widens this to April 2024 to June 2025 (section 6.2).
- **Assessment (moderate confidence):** this consolidation on rented servers is the same practice FalconFeeds observed in 2026.

**VPN exits, and one slip.** The RIPE Database recorded the blocks of all eight French addresses linked to OilAlpha (two from Recorded Future 2024, six from passive DNS for `hilan77112.ddns.net` in 2023) as "Dynamic IP Pool" of IPjetable, a French-language commercial VPN service, while they were in use. A dynamic-DNS record that points to a VPN exit means the update came through the VPN. On 18 and 19 May 2023 `hilan77112.ddns.net` pointed to two IPjetable exits; from 17:48 UTC on 19 May to at least 00:48 UTC on 20 May it pointed to `134.35.8.23`, a YemenNet broadband address. Later records, in November and December 2023, are IPjetable exits again.
- **Assessment (high confidence):** OilAlpha hid its dynamic-DNS updates behind IPjetable in 2023 and 2024; those addresses were shared by the VPN's customers and are not OilAlpha servers.
- **Assessment (moderate confidence):** the May 2023 record exposed a YemenNet line used by the operator, most likely when the VPN connection dropped. The address is in a shared pool and identifies no one by itself.

**GuardZoo.** `wwwgoogl.zapto.org` had five addresses between 10 March and 10 October 2023 and `somrasdc.ddns.net` three between 27 June and 22 October 2023, seven different addresses in all, every one in `134.35.0.0/21` or `134.35.8.0/21`. On 10 October 2023 at 18:08 UTC both names answered `134.35.5.242` within one second of each other: the two names pointed to the same machine at that moment. Reverse lookups of the seven addresses return only GuardZoo names. `134.35.9.243`, the second address in guardzoo-early-evidence, has no GuardZoo record in passive DNS.

**Phishing.** `kssnew.online` sat behind Cloudflare in January 2023 and on shared Hostinger hosting (`145.14.156.148`) from June 2023 to January 2024, so it was online more than a year before Recorded Future published it. The Hostinger address carries 158 names and must not be blocked.

**Shared infrastructure between the clusters.** None of the seven GuardZoo addresses appears for an OilAlpha name, and no OilAlpha address appears for a GuardZoo name. Both clusters updated from `134.35.8.0/21` in May 2023, OilAlpha on the 19th and GuardZoo on the 9th, and 10 of OilAlpha's 2022–2023 addresses sit in the same two /21 pools as GuardZoo's. Thousands of subscribers share these pools, so this suggests only that both operators connect through the same part of YemenNet's network.
- **Assessment (low confidence):** the two operators may be in the same area. The data does not show shared infrastructure.

Naming-pattern hunt: 32 hostnames built from OilAlpha's 2024 pattern for 16 other organisations did not exist on 12 December 2026 and are now watched daily ([`hunting/README.md`](../hunting/README.md)).

## 6. OilAlpha after its last report, 2024–2026

Recorded Future's July 2024 report is the last public list of OilAlpha indicators. To see what followed, this research pivoted in VirusTotal from the 18 hostnames of that list: the files that contacted each hostname, its DNS resolution history, and the history of every address it used from December 2025 on. The file report and sandbox behaviour of each sample found came next, and Koodous pages gave the app labels. The author ran the pivots on 14 December 2026 with his own free API key, using [`tools/vt_hunt.py`](../tools/vt_hunt.py). No sample was downloaded or run, and no actor address was contacted. Only derived observations are published; the raw VirusTotal answers stay out of the repository.

VirusTotal keeps one resolution record per hostname and address, with the date it last saw that answer. The dates in this section are therefore last-seen times; a hostname may have used an address before that date.

### 6.1 Six previously unreported builds

| First seen on VirusTotal | SHA-256 | Package | App label | Size | C2 in the sandbox run |
| --- | --- | --- | --- | --- | --- |
| 2 Nov 2024 | `93e0e3fa…` | `www.preston.net` | تسهيل2024 | 18.1 MB | `carversion.ddns.net` → `142.93.238.243:11775` |
| 24 May 2025 | `8503065c…` | `com.cscclz.fnbqcdwn` | Settings | 2.2 MB | `hotrmversion.ddns.net` → `142.93.238.243:44433` |
| 1 Jun 2025 | `b73e1c8e…` | `risk.hospitality.explained` | Google Service | 21.3 MB | `ho2hm1.ddns.net` → `161.35.64.174:44415` |
| 3 Jun 2025 | `e7e4a012…` | `com.sxf.ehktmryb` | Settings | 2.2 MB | `hotrmversion.ddns.net` → `142.93.238.243:44433` |
| 20 Feb 2026 | `511f6b25…` | `com.qmlvmrc.irsvrxg.xora.acrepolo` | VNICTR | 12.5 MB | `167.71.7.125:44455`, no DNS lookup |
| 22 Feb 2026 | `cc0dc4ea…` | `com.eevx.smhhcsmu.api` | Google ICON | 9.8 MB | `cqjtzqjtsrtjcqbv.dynns.com` → `167.71.7.125:11776` |

Full hashes, signing certificates, files written and bundled DEX hashes are in [`observations/vt_samples_2026-12-14.csv`](../observations/vt_samples_2026-12-14.csv).

All six are SpyNote/SpyMax builds. The four of 2024 and 2025 still called hostnames from Recorded Future's July 2024 list, up to eleven months after it was published. The two 2026 builds both connect to `167.71.7.125`, one through a new hostname and one straight to the address. Their ports follow two series, 444xx (44414 and 44449 in Recorded Future's report; now 44415, 44433 and 44455) and 1177x (11775 and 11776). All six drop the same five runtime modules in the sandbox. VirusTotal lists about 6,400 files that dropped each of them, mostly SpyNote/SpyMax builds named `ready.apk` and lures with no tie to Yemen, so they are SpyNote's own modules: they identify the family, not OilAlpha, and are not indicators ([`observations/vt_dropped_modules_2026-12-14.csv`](../observations/vt_dropped_modules_2026-12-14.csv)). Three builds of 2024 and 2025 share one signing certificate (SHA-1 `61ed377e…`); how common it is outside OilAlpha has not been checked.

**The "Inquiry" app.** On 10 May 2026 the Yemeni digital-security researcher Fahmi al-Bahith warned about a file named `الاستعلام_KSR_.apk` ("Inquiry KSR") spreading over WhatsApp and Telegram in the name of KSrelief. Yemen Window and Aden News reported the warning the same evening: once installed the app renames itself MINCOINAC, asks for the microphone, contacts and files, hides its icon and restarts itself. VirusTotal holds `cc0dc4ea…` under the name `الاستعلام KSR.apk`. It asks for 34 permissions, among them background location, the microphone, contacts, access to all files and the list of installed apps; it declares an accessibility service; and its launcher activity carries the category INFO, so no icon appears. VirusTotal first saw it on 22 February 2026, eleven weeks before the warning. The second 2026 build, `511f6b25…`, is 12,483,450 bytes, the 12.48 MB of one of FalconFeeds' two 2026 samples, and has separate activities for emulators and real devices. VirusTotal's first in-the-wild date for both 2026 builds is the same minute, 5 November 2026 at 19:52 UTC, which suggests one download location served both; the URLs need a premium key.

- **Assessment (high confidence):** the six builds belong to OilAlpha. Four use hostnames from Recorded Future's 2024 list, and the two 2026 builds use the server that carried 14 of those hostnames.
- **Assessment (high confidence):** `cc0dc4ea…` is a build of the KSrelief "Inquiry" app of the May 2026 warnings.
- **Assessment (moderate confidence):** the 2026 builds are the two samples FalconFeeds analysed. The size and timing match; FalconFeeds did not publish hashes.

### 6.2 Servers, 2024–2026

| Address | Hosting | Evidence | What it carried |
| --- | --- | --- | --- |
| `142.93.238.243` | DigitalOcean | Apr 2024–Jun 2025 | 16 hostnames of the 2024 list (last seen 11 Jun–2 Jul 2024), three again in Sep–Oct 2024 (mnemonic), `wineversion.pointto.us` (24 Apr 2024); C2 of three builds (TCP 11775, 44433) |
| 18 short-lived addresses | "Internet Security" blocks at Voxility, M247 and DataPacket | May 2024–Oct 2025, mostly from Dec 2024 | 13 of the 2024 hostnames, a new address every few days or weeks |
| `161.35.64.174` | DigitalOcean | Apr–Jun 2025 | `ho1hm2`, `ho2hm1`; C2 of `b73e1c8e…` (TCP 44415) |
| `134.122.52.61` | DigitalOcean | Jul–Aug 2025 | `ho1hm2`, `ho2hm1` (low confidence: a server or another exit) |
| `152.42.137.44` | DigitalOcean | Nov 2025–Jun 2026 | 31 published hostnames (last seen 16 Nov 2025–7 Feb 2026); 5 new ones in April and June 2026 |
| `167.71.7.125` | DigitalOcean | Nov 2025–Oct 2026 | 14 hostnames of the 2024 list (last seen 22 Nov 2025–2 Oct 2026); 8 new ones; C2 of both 2026 builds (TCP 11776, 44455) |
| `159.223.213.115` | DigitalOcean | Sep–Oct 2026 | 30 published hostnames (last seen 17 Sep–2 Oct 2026); 1 new one |

Per-address detail: [`observations/vt_servers_2026-12-14.csv`](../observations/vt_servers_2026-12-14.csv); every record: [`observations/vt_resolutions_2026-12-14.csv`](../observations/vt_resolutions_2026-12-14.csv).

OilAlpha never let go of the hostnames Recorded Future published. It moved them between rented servers and, from May 2024 to October 2025, across 18 short-lived addresses. RDAP shows each of those in a block assigned to "Internet Security - NL", "- BE", "- GB" or "- DE", or to the data centre itself, at Voxility, M247 and DataPacket in five countries; six of the seven blocks give the same contact domain. A hostname that moves every few days between such blocks is being updated through a VPN, as OilAlpha's hostnames were through IPjetable in 2023. These addresses are not listed as indicators.

In 2026 the hostnames sat on two DigitalOcean addresses: 30 on `159.223.213.115` and 14 on `167.71.7.125`, 44 of the 47 published hostnames that VirusTotal has history for. FalconFeeds counted 47 of 51 domains on two DigitalOcean servers in September 2026. It also shows `ho1hm2` and `ho2hm1` on the two DigitalOcean addresses Recorded Future published in 2024, which mnemonic's passive DNS did not.

- **Assessment (high confidence):** `167.71.7.125` was OilAlpha's C2 server in 2026. Both 2026 builds connect to it and 14 published hostnames pointed to it until October 2026.
- **Assessment (high confidence):** OilAlpha kept using hostnames from Recorded Future's 2024 list until October 2026.
- **Assessment (moderate confidence):** `159.223.213.115` and `167.71.7.125` are the two DigitalOcean servers FalconFeeds counted.
- **Assessment (moderate confidence):** the 18 short-lived addresses were VPN exits.

### 6.3 Fourteen hostnames absent from the cited public reports

| Hostname | Confidence | Basis |
| --- | --- | --- |
| `cqjtzqjtsrtjcqbv.dynns.com` | High | C2 of the "Inquiry" build in its sandbox run, 22 Feb 2026 |
| `tjqbsrtjcqjtzqjt.access.ly` | Moderate | `167.71.7.125` on 10 May 2026; the same "qjt" letter pattern as the build's C2 |
| `ucucw.dynns.com`, `ytreview.sytes.net` | Moderate | `167.71.7.125` on 10 May 2026, in the same minute |
| `sfagjrshxbvw.dynns.com` | Moderate | `167.71.7.125` on 10 May 2026 |
| `ijbugvrdxesz.dynns.com` | Moderate | `167.71.7.125` on 18 May 2026 |
| `ucucw.ddns.net` | Moderate | `167.71.7.125` on 19 May 2026; the label of `ucucw.dynns.com` in a second zone |
| `wineversion.pointto.us` | Moderate | IPjetable exit `141.255.145.49` (6 Nov 2023), `142.93.238.243` (24 Apr 2024), `167.71.7.125` (18 Aug 2026) |
| `dssdf2344332ddsdsfd.ddns.net` | Moderate | YemenNet `134.35.8.241` (13 Jun 2022) and `134.35.13.48` (14 Mar 2023); `159.223.213.115` (22 Sep 2026) |
| `ho1ho2.noip.us` | Moderate | `152.42.137.44` on 19 Apr 2026; the label follows `ho1hm2` and `ho2hm1` |
| `qjtuqjtqjtzqjtb.access.ly` | Moderate | `152.42.137.44` on 19 Apr 2026, in the same minute as `ho1ho2.noip.us` |
| `qjtuqjtqjtzqjtb.dynns.com` | Moderate | `152.42.137.44` on 9 Jun 2026; the same label in a second zone |
| `fytgrsfwa.mlbfan.org`, `fytsrsfws.nhlfan.net` | Moderate | `152.42.137.44` on 9 Jun 2026, within two minutes of `qjtuqjtqjtzqjtb.dynns.com` |
| `flightradar24dgsg.gotdns.ch` (lead) | Low | `167.71.7.125` on 16 Nov 2026, after the switch to `0.0.0.0`; different naming; no record on 14 Dec 2026. Watched, not blocked |

FalconFeeds' press release says six new hostnames were added in May 2026 and the most recent on 18 August. The six May hostnames on `167.71.7.125` (10 to 19 May) and `wineversion.pointto.us` on 18 August match both statements. FalconFeeds did not publish its names, so the match is by count and date only.

The names repeat habits: strings built from "qjt" (`cqjtzqjt…`, `tjqbsrtjcqjtzqjt`, `qjtuqjtqjtzqjtb`), one label registered in two zones (`ucucw`, `qjtuqjtqjtzqjtb`), and variations on earlier names (`ho1ho2` after `ho1hm2` and `ho2hm1`). Two have a longer history. `wineversion.pointto.us` pointed in November 2023 to an IPjetable exit in the same /24 as the exits `hilan77112.ddns.net` used that month, then to OilAlpha's servers of 2024 and 2026. `dssdf2344332ddsdsfd.ddns.net` pointed to YemenNet lines in 2022 and 2023, like the 2022–2023 hostnames, and to `159.223.213.115` in September 2026.

Three Windows files looked up `wineversion.pointto.us` in sandbox runs on 24 April 2024, the evening it pointed to `142.93.238.243`: two batch files, one named `XClient.bat` (the default client name of the XWorm builder), and a .NET executable. Recorded Future's 2023 report already listed Windows tools beside the Android ones. The link rests on one hostname, so the three hashes are marked for hunting only.

All 14 hostnames answered `0.0.0.0` with TTL 360 on 14 December 2026 between 20:01 and 20:04 UTC. The five new zones (`pointto.us`, `gotdns.ch`, `noip.us`, `mlbfan.org`, `nhlfan.net`) are No-IP zones as well, so the provider count of section 5.3 still holds.

- **Assessment (high confidence):** `cqjtzqjtsrtjcqbv.dynns.com` was OilAlpha C2 in 2026.
- **Assessment (moderate confidence):** the 13 other hostnames belong to OilAlpha.
- **Assessment (low confidence):** the three Windows files are OilAlpha tools.

### 6.4 Null-routed in early October 2026

In VirusTotal's history the last routable answer of an OilAlpha hostname is 2 October 2026 at 16:41 UTC and the first `0.0.0.0` answer is 8 October at 00:12 UTC, about a week after FalconFeeds' press release of 29 September. Sixteen hostnames have a recorded `0.0.0.0` answer from 8 to 31 October, two of the new ones among them. On 14 December all 14 new hostnames answered `0.0.0.0` with TTL 360, the answer No-IP gave the GuardZoo hostnames once it suspended that account. The change reached previously published and newly documented hostnames alike, which fits a suspension of the account rather than of single names.

- **Assessment (moderate confidence):** No-IP suspended OilAlpha's account or accounts between 2 and 8 October 2026, most likely after FalconFeeds' publication. This dates the change that section 5.2 inferred.

### 6.5 Checking a phone

The builds wrote files to shared storage, which any file manager shows as "Internal storage":

| Path | Seen in | Meaning |
| --- | --- | --- |
| `Config/sys/apps/log/log-<date>.txt` | `93e0e3fa…` (2024), `b73e1c8e…` (2025) | Daily log of SpyNote-family builds: any SpyNote infection, not only OilAlpha |
| `AppData/meta_data0` to `meta_data7` | `93e0e3fa…` (2024) | Names chosen by this build |
| `sysdata/sysinfo0` to `sysinfo7` | `8503065c…` (2025) | Names chosen by this build |
| `data/AAAxAQBAxAAAAABAYAEA…0` to `…7` | `cc0dc4ea…` (2026, "Inquiry") | Names chosen by this build |
| `apps/ijXE8U1T32j…0` to `…7` | `511f6b25…` (2026) | Names chosen by this build |

The nine package names of the known builds are in [`iocs/oilalpha/app_ids.txt`](../iocs/oilalpha/app_ids.txt) and in the MVT file, so `mvt-android check-adb --iocs stix/mvt/oilalpha_guardzoo.stix2` flags an installed build. Finding nothing proves nothing: the next build will use other names. A step-by-step guide for non-specialists is in [`SUBMIT.md`](../SUBMIT.md#check-your-phone-yourself).

## 7. Comparative assessment

| | GuardZoo | OilAlpha |
| --- | --- | --- |
| Malware | Dendroid RAT fork with more than 60 custom commands | Commodity SpyNote / SpyMax |
| C2 protocol | HTTPS to ASP.NET on IIS, self-signed certificate, `UID` and `Password` parameters | TCP to operator-chosen ports |
| Targets | Military personnel | Humanitarian, media and political targets tied to Yemen |
| Lures | Military documents and emblems, GPS mapping apps, a prayer app, an e-book | Aid agencies, cash assistance, beneficiary lists |
| Delivery | WhatsApp, WhatsApp Business, direct download | WhatsApp, forwarded chains |
| DDNS | No-IP | No-IP |
| ISP for C2 | YemenNet (2022 and 2026) | YemenNet (2022–2023), then mostly commercial hosting |

Shared traits: the PTC network, No-IP and WhatsApp delivery. Any operator working from Houthi-controlled Yemen is likely to share them, and the YemenNet pools overlap because both clusters' C2 machines were online through the same regional broadband service. Differences: the code base, the C2 design, the target set and the lure themes. These are choices an operator makes, and the two clusters made them differently.

- **Assessment (moderate confidence):** GuardZoo and OilAlpha are run by different operators working in the same environment. A shared sponsor cannot be ruled out, and this report takes no position on it.

## 8. Lure language

| Period | Cluster | Lure | Theme |
| --- | --- | --- | --- |
| 2022–2023 | OilAlpha | استعلام واحصائيات المساعدات النقدية المقدة للنازحين.apk | Inquiry and statistics on cash aid for displaced people |
| 2022–2023 | OilAlpha | اسماء المستفيدين من الحوالات النقدية لشهر فبراير.apk | Names of cash-transfer beneficiaries |
| 2022–2023 | OilAlpha | تطبيق استلام ارقام الحوالات الماليه.apk | App to receive money-transfer numbers |
| 2022–2023 | OilAlpha | unicef.apk, NRC ES.apk, KSR HM.apk | Aid agency names |
| 2024 | OilAlpha | المساعدات النقديه.apk ("Cash Incentives"), NRC Business .apk | Cash assistance, NGO staff app |
| Nov 2024 | OilAlpha | App label تسهيل2024 ("Facilitation 2024") | Aid procedure |
| May 2026 | OilAlpha | الاستعلام_KSR_.apk ("Inquiry KSR"), sent in a ZIP of about 13 MB, posing as KSrelief; the installed app shows MINCOINAC | Inquiry, aid |
| 2019–2020 | GuardZoo | Locate Your Phone, Anti Touch | Utility apps |
| Jan 2022 | GuardZoo | Alpin Quest Pro2022 | GPS mapping app used by soldiers |

OilAlpha has used the same small vocabulary for four years: استعلام (inquiry), المساعدات النقدية (cash assistance), الحوالات (transfers), المستفيدين (beneficiaries), النازحين (displaced people). Two or more of these words in the name of an APK or ZIP received over a messaging app is a strong warning sign for organisations in the region.

## 9. MITRE ATT&CK for Mobile

The layer file is [`attack/navigator_layer.json`](../attack/navigator_layer.json). Legacy IDs used in the sources are mapped to current ATT&CK for Mobile IDs.

| ID | Technique | Cluster | Evidence | Sources | Legacy ID in source |
| --- | --- | --- | --- | --- | --- |
| T1660 | Phishing | Both | WhatsApp lures impersonating aid organisations (OilAlpha) and military or utility apps (GuardZoo) | Recorded Future 2023, 2024; FalconFeeds 2026; Lookout 2024 | T1566 (enterprise) |
| T1655.001 | Masquerading: Match Legitimate Name or Location | Both | Apps named after UNICEF, NRC, KSrelief and others; GuardZoo military-themed apps and a trojanized AlpineQuest | Recorded Future 2023, 2024; Lookout 2024; guardzoo-early-evidence | |
| T1624.001 | Event Triggered Execution: Broadcast Receivers | OilAlpha | Listed by Recorded Future | Recorded Future 2023 | T1402 |
| T1636.004 | Protected User Data: SMS Messages | OilAlpha | SMS collection and exfiltration | Recorded Future 2023; FalconFeeds 2026 | T1412 |
| T1636.002 | Protected User Data: Call Log | OilAlpha | Call log access | Recorded Future 2023 | T1433 |
| T1430 | Location Tracking | Both | GPS tracking, background location in the 2026 builds (OilAlpha); device location upload (GuardZoo) | Recorded Future 2023; FalconFeeds 2026; VirusTotal; Lookout 2024 | |
| T1420 | File and Directory Discovery | Both | File discovery (OilAlpha); metadata of every file (GuardZoo) | Recorded Future 2023; Lookout 2024 | |
| T1421 | System Network Connections Discovery | OilAlpha | Listed by Recorded Future | Recorded Future 2023 | |
| T1422 | System Network Configuration Discovery | Both | Network configuration (OilAlpha); carrier and Wi-Fi configuration (GuardZoo) | Recorded Future 2023; Lookout 2024 | |
| T1426 | System Information Discovery | GuardZoo | Device model | Lookout 2024 | |
| T1429 | Audio Capture | OilAlpha | Microphone access; audio recording in the May 2026 warnings | Recorded Future 2023; FalconFeeds 2026; VirusTotal; Yemen Window | |
| T1512 | Video Capture | OilAlpha | Camera access | FalconFeeds 2026 | |
| T1616 | Call Control | OilAlpha | Call interception | FalconFeeds 2026 | |
| T1533 | Data from Local System | GuardZoo | Photos, documents and KMZ, WPT, RTE, TRK files | Lookout 2024 | |
| T1407 | Download New Code at Runtime | Both | Staged loading in 2026 builds (OilAlpha); DEX download from C2, deprecated April 2023 (GuardZoo) | FalconFeeds 2026; Lookout 2024 | |
| T1633 | Virtualization/Sandbox Evasion | OilAlpha | Anti-analysis checks in 2026 builds; separate emulator and real-device activities | FalconFeeds 2026; VirusTotal | |
| T1637 | Dynamic Resolution | OilAlpha | Reported for 2026 in public summaries of the FalconFeeds report | FalconFeeds 2026 | |
| T1437.001 | Application Layer Protocol: Web Protocols | GuardZoo | HTTPS to an ASP.NET C2 | Lookout 2024 | |
| T1521 | Encrypted Channel | OilAlpha | Listed by Recorded Future | Recorded Future 2023 | T1573 (enterprise) |
| T1544 | Ingress Tool Transfer | OilAlpha | Listed by Recorded Future | Recorded Future 2023 | T1105 (enterprise) |
| T1646 | Exfiltration Over C2 Channel | GuardZoo | Collected files uploaded to the C2 | Lookout 2024 | |
| T1628.001 | Hide Artifacts: Suppress Application Icon | OilAlpha | Launcher activity with category INFO, so no icon (2026 builds); the warnings say the icon disappears | VirusTotal; Yemen Window | |
| T1453 | Abuse Accessibility Features | OilAlpha | Accessibility service in the "Inquiry" build | VirusTotal | |
| T1418 | Software Discovery | OilAlpha | `QUERY_ALL_PACKAGES` in the "Inquiry" build; the warnings report the app list being sent | VirusTotal; Aden News | |
| T1406 | Obfuscated Files or Information | OilAlpha | Obfuscated, reflection-loaded code in every new build | VirusTotal | |

Recorded Future's 2023 list also includes T1447 (Delete Device Data), which is deprecated in ATT&CK for Mobile, and T1114 (Email Collection), an enterprise technique. Both are recorded in [`attack/mapping.csv`](../attack/mapping.csv) and left out of the layer.

## 10. Detection and hunting

**Network.** Load the blocklists and the Suricata rules. Alert, not only block, on the two GuardZoo hostnames: they no longer resolve, but a lookup means a device on your network probably still runs GuardZoo and is trying to reach its C2. Consider alerting on any lookup of a No-IP zone from phones used by staff in the region; both clusters depend on them and legitimate use on staff phones is rare.

**Network, 2026 C2.** The Suricata file adds a DNS rule for each of the 14 new hostnames and two rules for connection attempts to the 2026 C2 ports on `167.71.7.125` (TCP 11776 and 44455). The lead `flightradar24dgsg.gotdns.ch` is watched daily, not blocked.

**Mobile fleet.** Disable installation from unknown sources on managed Android devices. Flag the nine package names in [`iocs/oilalpha/app_ids.txt`](../iocs/oilalpha/app_ids.txt) in MDM inventories; the MVT file carries them too. Flag any app that requests Accessibility or device administrator rights, hides its launcher icon, or arrives as a ZIP. Run the YARA rules over APKs and their unpacked contents, since strings inside DEX files are compressed in the package.

**Analysts.** In VirusTotal or a similar corpus, look for Android packages first seen in 2026 whose names contain the lure words in section 8, then pivot on contacted hostnames under the 14 No-IP zones observed across the published, additional and lead hostnames. The [dns-watch workflow](../monitoring/README.md) resolves every tracked hostname and every naming-pattern candidate daily and opens an issue on any change. [`hunting/README.md`](../hunting/README.md) lists the passive DNS, certificate and lure pivots; [`docs/analysis.md`](analysis.md) covers sample triage, code-based YARA and MVT. [`tools/vt_hunt.py`](../tools/vt_hunt.py) repeats the VirusTotal pivots of section 6 with your own key.

## 11. Recommendations

**Humanitarian organisations and media outlets working on Yemen**

1. Block all 67 domains and alert on the two GuardZoo hostnames. Do not block the historical addresses: most are residential, VPN or shared-hosting addresses now used by other people.
2. Review DNS logs from May 2024 onward for any of the domains, and connection logs for `167.71.7.125` on TCP 11776 or 44455.
3. Tell staff and beneficiaries that the organisation never distributes apps over WhatsApp, Telegram or SMS.
4. Enforce multi-factor authentication on staff accounts; OilAlpha also runs credential phishing pages.

**Individuals**

1. Do not open APK or ZIP files received over WhatsApp, even from known contacts.
2. Get apps for aid agencies, including KSrelief, from their official websites or app stores only.
3. If you installed a suspicious file: disconnect from the internet, remove any unknown app, revoke Accessibility permissions and change your passwords from another device. Section 6.5 and [`SUBMIT.md`](../SUBMIT.md#check-your-phone-yourself) show what to look for.

**Infrastructure providers**

1. **No-IP:** done for GuardZoo; the account was suspended on 11 December 2026 (ticket 1079991). Preserving the account records and checking the same accounts for newer hostnames would help any follow-up. VirusTotal dates the OilAlpha switch to 2–8 October 2026 (section 6.4); No-IP's confirmation would settle who made it.
2. **YemenNet** ([abuse@yemen.net.ye](mailto:abuse@yemen.net.ye), per RIPE): can be notified for the record. A response is unlikely, given the network's control.
3. **DigitalOcean:** `167.71.7.125` and `159.223.213.115` carried OilAlpha C2 until October 2026. Its abuse team can check whether the same customer still holds them or holds others.

## 12. Disclosure

The live GuardZoo hostnames were reported to No-IP before this release. [Provider confirmation, screenshot processing note and evidence SHA-256](../takedowns/evidence/README.md).

| Time (UTC) | Event |
| --- | --- |
| 11 Dec 2026, 03:00 | Report sent to No-IP's abuse team (ticket 1079991): the two GuardZoo hostnames and the 47 null-routed OilAlpha hostnames |
| 11 Dec 2026, 03:13 | Both GuardZoo hostnames still resolve to `78.137.67.222` (TTL 60) |
| 11 Dec 2026, 15:09 | No-IP replies that its investigation is complete and the offending account(s) are suspended |
| 12 Dec 2026, 01:51 | Both GuardZoo hostnames answer `0.0.0.0` (TTL 360); three sampled OilAlpha hostnames unchanged |
| 13 Dec 2026, 20:58–21:04 | Full re-check of all 85 names, the 53 tracked hostnames and the 32 candidates: GuardZoo still suspended, no other change |
| 14 Dec 2026, 20:01–20:04 | The 14 new OilAlpha hostnames: all null-routed, the lead deleted. Nothing live to report |

## 13. Intelligence gaps

- The full FalconFeeds report: its 28 hostnames (14 found independently here may overlap them), its hashes and ATT&CK mapping.
- Whether a C2 service answered on the GuardZoo address before the suspension.
- Whether the GuardZoo operator moves to new hostnames, on No-IP or elsewhere.
- Passive DNS for the GuardZoo hostnames after October 2023 and for most OilAlpha hostnames: the public source used here has no later or no records. A commercial source would close much of this gap.
- The date at which guardzoo-early-evidence's two YemenNet addresses were seen.
- Confirmation from No-IP that its team suspended the OilAlpha records between 2 and 8 October 2026.
- Whether the signing certificate three builds share is unique to OilAlpha or common to SpyNote builds. (The five runtime modules were checked: about 6,400 unrelated samples carry each, so they are SpyNote's.)
- Where the two 2026 builds were downloaded from: VirusTotal records an in-the-wild date but shows the URLs only to premium keys.
- Analysis of the 2026 builds beyond VirusTotal's sandbox, and any 2026 GuardZoo samples.

## 14. Indicators

| Type | GuardZoo | OilAlpha | Total |
| --- | --- | --- | --- |
| Domains | 2 | 66 (50 published C2, 1 phishing, 14 new, 1 lead) | 68 |
| IPv4 addresses | 9 (8 historical, 1 from 11 Dec 2026) | 32 (2 servers of 2026; 30 historical, among them 8 VPN exits and 1 shared host) | 41 |
| IPv4 and TCP port | 0 | 5 (C2 in sandbox runs) | 5 |
| SHA-256 | 21 | 33 (24 published, 6 new builds, 3 Windows files for hunting) | 54 |
| Certificate SHA-1 | 1 (C2 TLS) | 4 (APK signing, for hunting) | 5 |
| Android package names | 0 | 9 | 9 |
| URI path | 1 | 0 | 1 |
| Lure and file names | 0 | 25 | 25 |

Full list with status, recommended action and confidence: [`iocs/iocs.csv`](../iocs/iocs.csv) (208 indicators). Detection content: [`detection/`](../detection/). Platform exports: [`stix/`](../stix/), [`misp/`](../misp/), and an MVT indicator file for checking phones, [`stix/mvt/oilalpha_guardzoo.stix2`](../stix/mvt/oilalpha_guardzoo.stix2).

## References

1. Recorded Future Insikt Group. *OilAlpha: A Likely Pro-Houthi Group Targeting Entities Across the Arabian Peninsula* (CTA-2023-0516). 16 May 2023. https://www.recordedfuture.com/research/oilalpha-likely-pro-houthi-group-targeting-arabian-peninsula
2. Recorded Future Insikt Group. *OilAlpha Malicious Applications Target Humanitarian Aid Groups Operating in Yemen* (CTA-2024-0709). July 2024. https://www.recordedfuture.com/research/oilalpha-spyware-used-to-target-humanitarian-aid-groups
3. Lookout Threat Lab. *Lookout Discovers Houthi Surveillanceware Targeting Middle Eastern Militaries*. 9 July 2024. https://www.lookout.com/threat-intelligence/guardzoo-houthi-android-surveillanceware
4. FalconFeeds.io. *FalconFeeds.io Confirms Pro-Houthi Espionage Group OilAlpha Is Active in 2026*. 29 September 2026. https://www.einpresswire.com/article/946063591/falconfeeds-io-confirms-pro-houthi-espionage-group-oilalpha-is-active-in-2026
5. The Hacker News. *OilAlpha: Emerging Houthi-linked Cyber Threat Targets Arabian Android Users*. 16 May 2023. https://thehackernews.com/2023/05/oilalpha-emerging-houthi-linked-cyber.html
6. Al-Subaie, M. *GuardZoo Early Evidence*. 2026. https://github.com/screem500/guardzoo-early-evidence
7. No-IP. *Why is My Hostname Expired or in Redemption?* https://www.noip.com/support/knowledgebase/why-is-my-hostname-pending-deletion
8. No-IP. *How Do I Report Abuse?* https://www.noip.com/support/knowledgebase/how-do-i-report-abuse
9. mnemonic. *Passive DNS API, version 3*. Queried 12 December 2026. https://api.mnemonic.no/pdns/v3/
10. RIPE NCC. *RIPE Database, object versions* (inetnum 141.255.144.0/24 and 141.255.145.0/24). Queried 12 December 2026. https://rest.db.ripe.net/
11. VirusTotal. File reports, sandbox behaviour, relations and DNS resolution history. Read 14 December 2026. https://www.virustotal.com/
12. Koodous. Public sample pages of the six new builds. Viewed 14 December 2026. https://koodous.com/
13. Yemen Window. *الباحث يكشف عن تطبيق خبيث ينتحل صفة الملك سلمان ويستهدف اليمنيين.. تجسس واختراق كامل*. 10 May 2026. https://www.yemen-window.com/news/219668
14. Aden News. *تطبيق خبيث ينتحل صفة مركز الملك سلمان لاختراق هواتف اليمنيين.. إليك ما يحدث*. 10 May 2026. https://adennews.net/174761

## Revision history

| Version | Date | Change |
| --- | --- | --- |
| 1.0.0 | 15 December 2026 | First public release: observations of 11 to 14 December 2026, the No-IP suspension of the GuardZoo account, and OilAlpha's 2024–2026 activity |

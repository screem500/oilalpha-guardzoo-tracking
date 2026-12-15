# OilAlpha and GuardZoo: Houthi-aligned Android espionage infrastructure, 2022–2026

Independent threat intelligence by Mijlad Al-Subaie ([@Al7lhh223](https://x.com/Al7lhh223)) · Data snapshot 11 December 2026, follow-up and passive DNS history 12 December 2026, full re-check 13 December 2026, OilAlpha's 2024–2026 activity from VirusTotal 14 December 2026 · TLP:CLEAR · Version 1.0.0

[العربية](README.ar.md) · [Full technical report](docs/report.en.md) · [التقرير التقني الكامل](docs/report.ar.md)

On 11 December 2026, both command-and-control hostnames that Lookout published for GuardZoo in July 2024 still resolved, to a residential ADSL address on Yemen's state-run network. This research reported them to No-IP, which suspended the account 12.2 hours after the report. On the same day, all 51 domains publicly attributed to OilAlpha were null-routed or gone, most of them with the same answer No-IP gave GuardZoo once suspended. This repository holds those observations, the public indicators from the cited reports and the additional indicators documented here, with detection content ready to deploy. It also follows OilAlpha after its last public report: six previously unreported builds, among them the KSrelief "Inquiry" app of May 2026, the servers behind them, and 14 hostnames absent from the cited public reports.

![Infrastructure status on 11 December 2026](docs/img/infrastructure.en.svg)

## OilAlpha in 2024–2026

Pivots in VirusTotal from the 2024 hostnames, read on 14 December 2026 with the author's own key ([report, section 6](docs/report.en.md#6-oilalpha-after-its-last-report-20242026)):

- **Six previously unreported SpyNote/SpyMax builds**, November 2024 to February 2026. One is the KSrelief "Inquiry" app (`الاستعلام KSR.apk`, package `com.eevx.smhhcsmu.api`) that Yemeni researchers warned about on 10 May 2026; VirusTotal saw it on 22 February, eleven weeks earlier. It hides its icon, declares an accessibility service and asks for the microphone, contacts, location and all files.
- **Published hostnames kept for two more years.** The 2024 hostnames moved from DigitalOcean `142.93.238.243` (April 2024 to June 2025) through 18 short-lived VPN-like exits to DigitalOcean again: `152.42.137.44`, `167.71.7.125` and `159.223.213.115`. Both 2026 builds call `167.71.7.125` (TCP 11776 and 44455).
- **14 hostnames absent from the cited public reports**, among them six added in May 2026 and one on 18 August, the two additions FalconFeeds described without naming them. All are No-IP hostnames and all answer `0.0.0.0` now.
- **Null-routed between 2 and 8 October 2026**, published and new hostnames alike, about a week after FalconFeeds' report: most likely an account suspension by No-IP.
- **Additional indicators documented here:** 15 hostnames (one a lead, watched but not blocked), 5 servers, 5 C2 endpoints, 6 sample hashes, 9 Android package names, and file paths for checking a phone.

**Received the "Inquiry" app or another unexpected APK?** [Check your phone yourself](SUBMIT.md#check-your-phone-yourself) · [افحص جوالك بنفسك](SUBMIT.ar.md#افحص-جوالك-بنفسك)

## Key findings

1. **GuardZoo's C2 hostnames were live until reported.** `wwwgoogl.zapto.org` and `somrasdc.ddns.net` both answered `78.137.67.222` (TTL 60) at 01:32 and again at 03:13 UTC on 11 December. RIPE lists the address in `YEMEN-NET-ADSL-POOL26_1`, held by the Public Telecommunication Corporation (YemenNet). Free No-IP hostnames expire unless confirmed every 30 days, so keeping these two alive 29 months after disclosure took either monthly confirmation or a paid plan. After a report from this research, No-IP suspended the account the same day (ticket 1079991). On 12 December both hostnames answered `0.0.0.0` (TTL 360), and a full re-check on 13 December found them, and every other tracked name, unchanged.
2. **OilAlpha's published infrastructure is suspended, not deleted.** Recorded Future's 2023 and 2024 reports list 51 domains: 50 C2 hostnames and one phishing domain. On 11 December, 47 still existed but answered `0.0.0.0` (TTL 360), 3 had no record and the phishing domain returned NXDOMAIN. VirusTotal's history dates the switch to between 2 and 8 October 2026. A control query under every zone returns an empty answer, so `0.0.0.0` is set on the record, not the provider's default. Once No-IP suspended the GuardZoo account, its hostnames returned exactly the same `0.0.0.0`, TTL 360 answer. The 47 OilAlpha records were therefore most likely suspended by No-IP rather than parked by the operator (moderate confidence).
3. **The split matches FalconFeeds.** FalconFeeds' September 2026 report counted 47 of 51 historical OilAlpha domains resolving to two DigitalOcean servers, very likely the same public set. Seeing 47 records kept and 4 gone in December is consistent with the live set being suspended after that disclosure. The 28 hostnames FalconFeeds tracks for 2026 are not public; this research found 14 independently.
4. **One provider, one takedown channel.** The 52 previously published dynamic-DNS hostnames across both clusters sit on nine zones run by No-IP (SOA `nf1.no-ip.com`). A single report to No-IP disabled both live GuardZoo hostnames 12.2 hours after it was sent.
5. **Separate operators, shared environment (moderate confidence).** The two clusters differ in code base (a Dendroid fork against SpyNote/SpyMax), C2 protocol, targets and lures. They share an ISP, a DDNS provider and WhatsApp delivery. In 2022–2023 their C2 addresses came from the same two YemenNet broadband pools (`134.35.0.0/21` and `134.35.8.0/21`). That points to a common service area, not a common operator: each /21 pool holds 2,048 addresses shared by many subscribers. Passive DNS shows no address used by both clusters.
6. **Four years of the same lure vocabulary.** OilAlpha file names from 2022 pair "استعلام" (inquiry) with cash assistance for displaced people. The May 2026 lure that impersonated the King Salman Humanitarian Aid and Relief Centre (KSrelief) used the same word.
7. **Field evidence before public reporting.** The January 2022 GuardZoo sample documented in [guardzoo-early-evidence](https://github.com/screem500/guardzoo-early-evidence) predates Lookout's discovery of GuardZoo (October 2022) and the first public tracking of OilAlpha's predecessor clusters (spring 2022).
8. **A DigitalOcean server absent from the cited public reports.** Passive DNS shows `nrcversion.ddns.net`, `carversion.ddns.net` and `euseus.dynns.com`, all from Recorded Future's July 2024 list, on one DigitalOcean address, `142.93.238.243`, from 20 September to 10 October 2024; VirusTotal shows it in use from April 2024 to June 2025. OilAlpha kept using published hostnames and consolidated them on a rented server, the practice FalconFeeds saw again in 2026. Other tenants used the address before, so it is a historical indicator only.
9. **VPN exits, and one slip.** The eight French addresses linked to OilAlpha were exits of IPjetable, a commercial VPN service: the RIPE Database recorded their blocks as its "Dynamic IP Pool" when they were used. On 19 May 2023, between VPN exits, `hilan77112.ddns.net` pointed for at least seven hours to a YemenNet broadband address, most likely when the VPN dropped (moderate confidence).
10. **The next names are watched.** 32 hostnames built from OilAlpha's 2024 naming pattern for 16 other aid organisations did not exist on 12 December 2026. A daily workflow resolves them with every tracked hostname and opens an issue the day anything changes.

## Timeline

![Timeline of GuardZoo and OilAlpha, 2019 to 2026](docs/img/timeline.en.svg)

## How the two clusters compare

| | GuardZoo | OilAlpha (TAG-62) |
| --- | --- | --- |
| Reported by | Lookout, July 2024 | Recorded Future, May 2023 and July 2024; FalconFeeds, September 2026 |
| Malware base | Fork of the leaked Dendroid RAT | Commodity SpyNote / SpyMax |
| Targets | Military personnel; victims mainly in Yemen, Saudi Arabia, Egypt, Oman, UAE, Qatar and Turkey | Humanitarian organisations, journalists and political figures tied to Yemen |
| Lures | Military documents, GPS mapping apps, a trojanized AlpineQuest | Aid, cash assistance and NGO apps (UNICEF, NRC, CARE, KSrelief) |
| C2 protocol | HTTPS to an ASP.NET backend, self-signed certificate | TCP to operator-chosen ports: 44414 and 44449 in the 2024 report; 11775, 11776, 44415, 44433 and 44455 in the 2024–2026 builds |
| C2 hosting | YemenNet residential pools in 2023 and in December 2026 | YemenNet pools and IPjetable VPN exits in 2022–2023; DigitalOcean servers and VPN-like exits in 2024–2025; DigitalOcean in 2025–2026 |
| DDNS | No-IP (`zapto.org`, `ddns.net`) | No-IP (`ddns.net`, `sytes.net`, `dynns.com` and five more zones) |
| Status, 11–14 Dec 2026 | Both C2 hostnames resolving on 11 Dec; suspended by No-IP the same day after a report | 47 published and 14 new hostnames null-routed since early October 2026, 3 removed, phishing domain gone |

## Repository contents

| Path | Contents |
| --- | --- |
| [`iocs/`](iocs/) | `iocs.csv` and `iocs.json`: 208 indicators with status, recommended action and confidence; plain lists per cluster, including OilAlpha's 2026 hostnames, C2 endpoints and Android package names |
| [`observations/`](observations/) | DNS results for all 53 domains, the nine No-IP zone controls, RDAP registration for 41 addresses, the follow-up check of 12 December, the full re-check of all 85 names on 13 December, passive DNS history, RIPE Database history, InternetDB and naming-pattern results; from 14 December, VirusTotal resolution history, servers, samples and dropped modules, and the DNS check of the new hostnames and zones |
| [`detection/blocklists/`](detection/blocklists/) | Domain list, hosts file, BIND response-policy zone, Unbound configuration |
| [`detection/suricata/`](detection/suricata/) | 70 rules: one DNS rule per domain, one TLS certificate rule and two rules for the 2026 C2 endpoints |
| [`detection/sigma/`](detection/sigma/) | DNS rules for each cluster and a proxy rule for the GuardZoo DEX update path |
| [`detection/yara/`](detection/yara/) | Two rules for C2 hostnames in APK, DEX and `resources.arsc` files |
| [`stix/`](stix/) | STIX 2.1 bundle: report, intrusion sets, malware, infrastructure, indicators, notes and ATT&CK techniques; [`stix/mvt/`](stix/mvt/) holds an indicator file for checking phones with MVT |
| [`misp/`](misp/) | MISP event, ready to import |
| [`attack/`](attack/) | ATT&CK Navigator layer (Mobile) and a mapping table with source for every technique |
| [`hunting/`](hunting/README.md) | Naming-pattern candidates, leads, passive DNS and certificate pivots, the Arabic lure lexicon, device artefacts for checking a phone |
| [`monitoring/`](monitoring/README.md) | Daily DNS watch: the log and the summary of the latest run |
| [`takedowns/`](takedowns/README.md) | Takedown process, report templates, the ledger and provider-confirmation evidence with a SHA-256 |
| [`docs/`](docs/) | Technical report in English and Arabic, diagrams, and the [sample analysis guide](docs/analysis.md) |
| [`tools/`](tools/) | `data.py` (single source of truth), `build.py`, `validate.py`, `dns_watch.py`, `hunt_candidates.py`, `lure_score.py`, `apk_triage.py`, `yara_from_dex.py`, `fetch_samples.py`, `vt_hunt.py` |
| [`tests/`](tests/) | Offline tests with synthetic fixtures |
| [`SUBMIT.md`](SUBMIT.md) | How to send a sample or a lead safely, and how to check a phone yourself |

Every generated file is built from `tools/data.py`. Continuous integration rebuilds the repository, fails if a committed file is out of date, runs the validation suite and the unit tests, and compiles the YARA rules.

## Using the data

Block at the resolver:

```
Pi-hole / AdGuard Home   add detection/blocklists/domains.txt as a blocklist
BIND                     load detection/blocklists/rpz.zone as a response-policy zone
Unbound                  include: "detection/blocklists/unbound.conf"
```

Network and log detection:

```
suricata.yaml            rule-files: [ oilalpha_guardzoo.rules ]   (Suricata 6 or later)
sigma convert -t splunk --without-pipeline detection/sigma/
yara -r detection/yara/oilalpha_guardzoo.yar sample.apk sample_unpacked/
```

Threat intelligence platforms:

```
MISP                     Event actions > Import from > MISP JSON > misp/oilalpha_guardzoo_2026-12-11.json
OpenCTI                  Data import > STIX 2.1 bundle > stix/oilalpha_guardzoo_2026-12-11.json
ATT&CK Navigator         Open existing layer > Upload > attack/navigator_layer.json
MVT (phones)             mvt-android check-adb --iocs stix/mvt/oilalpha_guardzoo.stix2
                         mvt-android check-backup --iocs stix/mvt/oilalpha_guardzoo.stix2 /path/to/backup/
```

Keep watching the hostnames (DNS only, no contact with the resolved addresses). The [dns-watch workflow](monitoring/README.md) does this daily on GitHub Actions; to run it yourself:

```
python3 tools/dns_watch.py --hosts detection/blocklists/domains.txt --hosts hunting/candidates.txt --hosts hunting/leads.txt
```

Repeat the VirusTotal pivots with your own free key (metadata only; keep the output folder out of the repository):

```
export VT_API_KEY=...
python3 tools/vt_hunt.py --domains-file iocs/oilalpha/domains_c2_2026.txt
```

Triage a sample or score a message (see [`docs/analysis.md`](docs/analysis.md) and [`hunting/README.md`](hunting/README.md)):

```
python3 -I tools/apk_triage.py sample.apk
python3 tools/lure_score.py "اسماء المستفيدين من الحوالات النقدية.apk"
```

Rebuild and check after editing `tools/data.py`:

```
python3 tools/build.py && python3 tools/validate.py
```

Treat IP addresses with care. The historical OilAlpha and GuardZoo addresses sit in shared residential pools, are VPN exits or shared hosting, or have been reassigned; `iocs.csv` marks them `context_only`. The last address of the GuardZoo hostnames, from before the suspension, is marked `block_short_term` because it is a dynamic residential address. So are `167.71.7.125` and `159.223.213.115`, OilAlpha's DigitalOcean servers until October 2026, which may since have been reassigned.

## Disclosure

The live GuardZoo hostnames were reported to No-IP before this release. No-IP suspended the account 12.2 hours after the report. [Provider confirmation, processing note and evidence SHA-256](takedowns/evidence/README.md).

| Time (UTC) | Event |
| --- | --- |
| 11 Dec 2026, 03:00 | Report sent to No-IP's abuse team (ticket 1079991): the two GuardZoo hostnames and the 47 null-routed OilAlpha hostnames |
| 11 Dec 2026, 03:13 | Both GuardZoo hostnames still resolve to `78.137.67.222` (TTL 60) |
| 11 Dec 2026, 15:09 | No-IP replies that its investigation is complete and the offending account(s) are suspended |
| 12 Dec 2026, 01:51 | Both GuardZoo hostnames answer `0.0.0.0` (TTL 360); three sampled OilAlpha hostnames unchanged |
| 13 Dec 2026, 20:58–21:04 | Full re-check of all 85 names, the 53 tracked hostnames and the 32 candidates: GuardZoo still suspended, no other change |
| 14 Dec 2026, 20:01–20:04 | The 14 new OilAlpha hostnames all answer `0.0.0.0` (TTL 360) and the lead has no record: nothing live to report |

Raw results: [`observations/dns_2026-12-12_followup.csv`](observations/dns_2026-12-12_followup.csv), [`observations/dns_2026-12-13_recheck.csv`](observations/dns_2026-12-13_recheck.csv), [`observations/dns_2026-12-14.csv`](observations/dns_2026-12-14.csv).

## Method

All collection was passive. Indicators come from the appendices of the Recorded Future reports, the Lookout report, the FalconFeeds press release and guardzoo-early-evidence. Each of the 53 domains was resolved through Google Public DNS, a non-filtering resolver, in two windows on 11 December 2026 (01:30–02:00 and 02:20–02:35 UTC); the two GuardZoo hostnames were queried at 01:32 and again at 03:13 UTC, the second time with a cache-busting parameter, and once more on 12 December after the No-IP report. A random label under each DDNS zone served as a control and identified the zone operator from its SOA record. Registration data for every address came from RIPE and ARIN RDAP, and the RIPE Database history gave the holder of the French blocks at the time of use. Passive DNS history came from mnemonic's public API on 12 December 2026. The VirusTotal part used `tools/vt_hunt.py`, which read metadata on 14 December 2026 with the author's own free key: files that contacted the 2024 hostnames, the DNS resolution history of the hostnames and of the addresses they used since December 2025, and the file reports and sandbox behaviour of the samples found; Koodous pages gave the app labels. Only derived observations are published. No connection was made to any resolved address, C2 panel or sample, and no sample was downloaded. The [technical report](docs/report.en.md) sets out the method, confidence levels and gaps in full.

## Limitations

- A resolving hostname shows a maintained DNS record. It does not show that a C2 service answers on that address, and this work did not test it.
- The observations come from one resolver over two days. Dynamic addresses change; re-check before acting on an IP.
- Passive DNS came from one public source with partial coverage: 7 of the 11 OilAlpha hostnames checked had no record, and nothing for GuardZoo after October 2023.
- The full FalconFeeds report is not public. Its 28 tracked hostnames are not published; the 14 found here may overlap them only in part. The 2026 builds here are probably its two 2026 samples (the 12.48 MB size matches), which cannot be confirmed. T1637 comes from public summaries of the report.
- VirusTotal keeps one resolution record per hostname and address with the date it last saw it, so its dates are last-seen times, and it only knows the answers someone asked it about.
- No sample was downloaded or run for this work. Sample facts come from VirusTotal's reports and sandbox runs and from Koodous pages. The triage and YARA tools are tested on synthetic files only.
- Attribution to Houthi-aligned actors is that of Recorded Future and Lookout.

## Sources

- Recorded Future Insikt Group, [OilAlpha: A Likely Pro-Houthi Group Targeting Entities Across the Arabian Peninsula](https://www.recordedfuture.com/research/oilalpha-likely-pro-houthi-group-targeting-arabian-peninsula), 16 May 2023
- Recorded Future Insikt Group, [OilAlpha Malicious Applications Target Humanitarian Aid Groups Operating in Yemen](https://www.recordedfuture.com/research/oilalpha-spyware-used-to-target-humanitarian-aid-groups), July 2024
- Lookout Threat Lab, [Lookout Discovers Houthi Surveillanceware Targeting Middle Eastern Militaries](https://www.lookout.com/threat-intelligence/guardzoo-houthi-android-surveillanceware), 9 July 2024
- FalconFeeds.io, [FalconFeeds.io Confirms Pro-Houthi Espionage Group OilAlpha Is Active in 2026](https://www.einpresswire.com/article/946063591/falconfeeds-io-confirms-pro-houthi-espionage-group-oilalpha-is-active-in-2026), 29 September 2026
- Mijlad Al-Subaie, [GuardZoo Early Evidence](https://github.com/screem500/guardzoo-early-evidence), 2026
- No-IP, [Why is my hostname expired or in redemption?](https://www.noip.com/support/knowledgebase/why-is-my-hostname-pending-deletion) and [How do I report abuse?](https://www.noip.com/support/knowledgebase/how-do-i-report-abuse); [ticket 1079991 provider-confirmation evidence](takedowns/evidence/README.md)
- mnemonic, [passive DNS API v3](https://api.mnemonic.no/pdns/v3/), queried 12 December 2026; RIPE NCC, [RIPE Database](https://rest.db.ripe.net/) object versions
- [VirusTotal](https://www.virustotal.com/) file reports, sandbox behaviour, relations and DNS resolution history, read 14 December 2026; [Koodous](https://koodous.com/) sample pages
- Yemen Window, [الباحث يكشف عن تطبيق خبيث ينتحل صفة الملك سلمان ويستهدف اليمنيين](https://www.yemen-window.com/news/219668), and Aden News, [تطبيق خبيث ينتحل صفة مركز الملك سلمان لاختراق هواتف اليمنيين](https://adennews.net/174761), 10 May 2026

## Citation

Al-Subaie, M. (2026). *OilAlpha and GuardZoo: Houthi-aligned Android espionage infrastructure, 2022–2026* (Version 1.0.0) [Data set]. https://github.com/screem500/oilalpha-guardzoo-tracking

Machine-readable metadata is in [`CITATION.cff`](CITATION.cff) and, for Zenodo, [`.zenodo.json`](.zenodo.json).

## Author

Mijlad Al-Subaie, independent security researcher, Saudi Arabia. X: [@Al7lhh223](https://x.com/Al7lhh223) · GitHub: [screem500](https://github.com/screem500). Related work: [guardzoo-early-evidence](https://github.com/screem500/guardzoo-early-evidence), [cti-reports](https://github.com/screem500/cti-reports).

## License

Data, documentation, detection rules and diagrams are released under [CC BY 4.0](LICENSE). The code in `tools/` is released under the [MIT License](LICENSE-CODE). The indicators are published for defence; do not interact with the listed infrastructure.

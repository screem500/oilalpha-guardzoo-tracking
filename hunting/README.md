[العربية](README.ar.md)

# Hunting

How this repository looks for OilAlpha and GuardZoo infrastructure that nobody has published yet, what it found on 12 December 2026, and how to repeat every step. All collection is passive: public reports, Google Public DNS, passive DNS, RIPE and ARIN registration data and Shodan InternetDB. Nothing here sends a packet to actor infrastructure.

## 1. Naming-pattern candidates

Recorded Future's 2024 list pairs an organisation code with a fixed suffix: `ksrversion.ddns.net` and `ksrversionhid.sytes.net`, `nrcversion.ddns.net` and `nrcversionhid.sytes.net`, and so on. If the operators keep the habit, the next hostnames are predictable. [`tools/data.py`](../tools/data.py) applies the two patterns to 16 organisations that work in Yemen or that OilAlpha impersonated before, which gives 32 candidates in [`candidates.txt`](candidates.txt).

Result on 12 December 2026: none of the 32 exists. Every query returned NOERROR with an empty answer, which in No-IP zones is also what an unregistered name returns (the zone controls in [`observations/dns_zone_controls_2026-12-11.csv`](../observations/dns_zone_controls_2026-12-11.csv) show this). Details are in [`observations/candidates_2026-12-12.csv`](../observations/candidates_2026-12-12.csv).

The candidates stay in the daily watch ([`monitoring/`](../monitoring/README.md)), so the day one of them is registered, an issue opens. To try other codes without editing the dataset:

```
python3 tools/hunt_candidates.py --code mercy --code yrc > /tmp/extra.txt
python3 tools/dns_watch.py --hosts /tmp/extra.txt --log /tmp/extra_log.csv
```

## 2. Passive DNS

Passive DNS records which addresses a hostname pointed to in the past, as seen by sensors that observe DNS answers. This repository used the public mnemonic API, which needs no key: `https://api.mnemonic.no/pdns/v3/<hostname or address>`. Results are in [`observations/pdns_mnemonic_2026-12-12.csv`](../observations/pdns_mnemonic_2026-12-12.csv) and [`observations/pdns_reverse_2026-12-12.csv`](../observations/pdns_reverse_2026-12-12.csv).

| Finding | Evidence | Confidence |
|---|---|---|
| A DigitalOcean server, 142.93.238.243, hosted three OilAlpha C2 hostnames from 20 September to 10 October 2024, about ten weeks after Recorded Future's report. No report lists this address. | `nrcversion.ddns.net`, `carversion.ddns.net`, `euseus.dynns.com` | High that the hostnames pointed there; the address had other tenants before |
| OilAlpha's French addresses were VPN exits, not servers. The RIPE Database recorded their blocks as IPjetable "Dynamic IP Pool" when they were used. IPjetable was a commercial VPN service. | [`observations/ripe_history_2026-12-12.csv`](../observations/ripe_history_2026-12-12.csv), eight addresses | High |
| On 19 May 2023, after two VPN exits, `hilan77112.ddns.net` pointed for at least seven hours to a YemenNet broadband address, 134.35.8.23. | Two sightings, 17:48 and 00:48 UTC | Moderate that this exposed the operator's own line |
| GuardZoo's two hostnames moved across seven YemenNet addresses in 2023, all in two /21 pools. On 10 October 2023 both pointed to 134.35.5.242 at the same moment. | Eight records | High |
| The kssnew.online phishing site was on shared Hostinger hosting from June 2023 to January 2024, and behind Cloudflare in January 2023. | Seven records | High |
| No exact address was shared by OilAlpha and GuardZoo in the data available. Both used the same YemenNet /21 pool in May 2023, ten days apart, which is weak: thousands of subscribers share such a pool. | Reverse lookups of every GuardZoo address | Weak link only |

Seven OilAlpha hostnames returned no record, so mnemonic's coverage is partial. A commercial passive DNS source (VirusTotal relations, Validin, DomainTools, Silent Push) will hold more.

Rules for a co-resolution claim:

1. Same address and overlapping time. A residential or VPN address is reused by other people within hours, so two names seen on it months apart prove nothing.
2. Check the holder at the time of use, not today's registration. The RIPE Database keeps old versions: `https://rest.db.ripe.net/ripe/inetnum/<first> - <last>/versions` then `/versions/<n>.json`.
3. Publish third-party names only as counts. The reverse files here count unrelated names and never list them.

## 3. Certificates, banners and exposure

Lookout published the SHA-1 of the GuardZoo C2's self-signed TLS certificate, `51a35108b7a2c8d4a199d5c872927ee13d66b4a8`. Search engines that store scanned certificates can find other servers presenting it:

- Shodan (account needed): `ssl.cert.fingerprint:51a35108b7a2c8d4a199d5c872927ee13d66b4a8`
- urlscan.io certificate search, field `sha1`
- Censys certificate search with the SHA-1 value

Shodan InternetDB (free, no key: `https://internetdb.shodan.io/<ip>`) had no data for the last GuardZoo address, 78.137.67.222, or for the 2024 DigitalOcean server on 12 December 2026; a control query for 8.8.8.8 answered normally ([`observations/internetdb_2026-12-12.csv`](../observations/internetdb_2026-12-12.csv)). Old cloud addresses are not checked further because their current tenants are someone else.

## 4. Lures

OilAlpha's lures are Android apps sent over WhatsApp and Telegram with names of aid programmes and cash transfers. [`lure_lexicon.json`](lure_lexicon.json) collects the terms from published lure file names, impersonated organisations and delivery wording, each tagged with its source. [`tools/lure_score.py`](../tools/lure_score.py) normalises Arabic spelling and ranks text for human review:

```
python3 tools/lure_score.py "اسماء المستفيدين من الحوالات النقدية لشهر فبراير.apk"
python3 tools/lure_score.py --jsonl posts.jsonl --field text > scored.jsonl
```

Every published Arabic lure file name scores medium or high, but the lexicon was built from those names, so treat that as a floor, not a measured detection rate.

Watching public Telegram channels and groups that share aid news for Yemen:

1. Read public channels only. Do not join private groups under a false identity and do not message anyone.
2. Export posts with Telegram Desktop (Export chat history, JSON) and score them with `--jsonl`.
3. When a post offers an `.apk`, record the post link, date, file name and size. Do not download it on a personal device.
4. Send the hash or the post link through [`SUBMIT.md`](../SUBMIT.md). Never post a live lure link publicly.

## 5. VirusTotal pivots

[`tools/vt_hunt.py`](../tools/vt_hunt.py) reads VirusTotal metadata with your own free key (4 requests a minute, 500 a day): for each hostname the files that contacted it, the files that contain it and its DNS resolution history, then the same for every address a hostname used since a given day. With `--files` it reads the report, sandbox behaviour and relations of each sample. Nothing is downloaded and nothing touches the actor's servers. Answers are cached in the output folder; keep that folder out of the repository, because it holds raw VirusTotal data.

```
export VT_API_KEY=...
python3 tools/vt_hunt.py                                   # the 18 hostnames of 2024
python3 tools/vt_hunt.py --domains-file iocs/oilalpha/domains_c2_2026.txt
python3 tools/vt_hunt.py --files <sha256> ... --out vt_files
```

What it found on 14 December 2026 (report section 6): six previously unreported builds ([`observations/vt_samples_2026-12-14.csv`](../observations/vt_samples_2026-12-14.csv)), the servers of 2024 to 2026 ([`observations/vt_servers_2026-12-14.csv`](../observations/vt_servers_2026-12-14.csv)), 171 resolution records ([`observations/vt_resolutions_2026-12-14.csv`](../observations/vt_resolutions_2026-12-14.csv)) and 14 new hostnames. VirusTotal keeps one record per hostname and address with the date it last saw it, so read every date as last seen.

Open pivots:

- [`leads.txt`](leads.txt): hostnames with one weak link, watched daily and not blocked. Promote a lead only on a second, independent link.
- The signing certificate three builds share: if few unrelated samples carry it, it becomes an OilAlpha indicator; if many do, it is the builder's. The five runtime modules every new build dropped were checked this way: VirusTotal lists about 6,400 files that dropped each, so they are SpyNote's and stay out of the indicators ([`observations/vt_dropped_modules_2026-12-14.csv`](../observations/vt_dropped_modules_2026-12-14.csv)). The `execution_parents` count in `files/<sha256>.json` of a `--files` run gives this number.
- The in-the-wild download URLs of the two 2026 builds, which need a premium key.
- [`device_artifacts.csv`](device_artifacts.csv): files the builds wrote to shared storage, for checking a phone by hand ([`SUBMIT.md`](../SUBMIT.md#check-your-phone-yourself)).

## 6. Ground rules

- Passive only. Never connect to a C2 address, never test a login, never interact with a live lure.
- A lead is not proof. Verify it as described in [`takedowns/README.md`](../takedowns/README.md) before reporting it to a provider.
- Keep personal data out of the repository: victims, senders and third parties.

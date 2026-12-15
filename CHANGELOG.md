# Changelog

All notable changes to this dataset are recorded here. Versions follow [Semantic Versioning](https://semver.org/): a new observation snapshot or indicator set raises the minor version; corrections raise the patch version.

## 1.0.0 – 2026-12-15

First public release, with observations from 11 to 14 December 2026.

Observations

- 11 December: DNS for all 53 published domains in two windows, nine No-IP zone controls and RDAP registration of the addresses ([`observations/`](observations/))
- 11 December: the two live GuardZoo hostnames and the 47 null-routed OilAlpha hostnames reported to No-IP (ticket 1079991); No-IP suspended the GuardZoo account 12.2 hours after the report; its confirmation is kept with a SHA-256 ([`takedowns/`](takedowns/), [`takedowns/evidence/`](takedowns/evidence/README.md))
- 12 December: a follow-up check confirming the suspension; passive DNS history from mnemonic, the RIPE Database history of the French addresses (IPjetable VPN exits), Shodan InternetDB, and a naming-pattern hunt of 32 candidate hostnames, none of them existing
- 13 December: a full re-check of all 85 names; nothing had changed
- 14 December: OilAlpha in 2024–2026 from VirusTotal: six previously unreported SpyNote/SpyMax builds, among them the KSrelief "Inquiry" app of the May 2026 warnings; the servers of 2024 to 2026; 14 new hostnames and one lead; the null-routing of 2 to 8 October 2026; a DNS check of the new hostnames and five more No-IP zones. The five runtime modules every build drops proved to be SpyNote's own, not OilAlpha indicators

Contents

- 208 indicators with status, recommended action and confidence, and plain lists per cluster ([`iocs/`](iocs/)), including C2 endpoints with their TCP port, Android package names and APK signing certificates
- Detection: 70 Suricata rules, 3 Sigma rules, 2 YARA rules, blocklists for Pi-hole, hosts files, BIND RPZ and Unbound, and an MVT indicator file that includes the package names
- STIX 2.1 bundle, MISP event and an ATT&CK for Mobile Navigator layer covering 25 techniques
- Technical report and diagrams in English and Arabic, and a guide to checking a phone ([`SUBMIT.md`](SUBMIT.md), [`SUBMIT.ar.md`](SUBMIT.ar.md))
- Tools with offline tests: `build.py` (single source of truth in `data.py`), `validate.py`, `dns_watch.py`, `hunt_candidates.py`, `lure_score.py` with an Arabic lure lexicon, `fetch_samples.py`, `apk_triage.py`, `yara_from_dex.py` and `vt_hunt.py`
- `apk_triage.py` checks a sample against all 67 blocked domains, the 51 hashes, the nine package names, seven C2 ports and the recorded signing certificates; a match on a certificate, a historical address or a port alone is reported as supporting evidence only, and parsing of APK, ZIP, DEX, binary XML and DER input is bounded for hostile files
- Workflows: a daily dns-watch of every tracked hostname, candidate and lead, and a release workflow

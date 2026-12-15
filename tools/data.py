"""Single source of truth for the OilAlpha / GuardZoo tracking dataset.

Every generated file in this repository (IOC lists, observations, detection
rules, STIX, MISP, ATT&CK layer, diagrams) is built from this module by
tools/build.py. Edit here, then rebuild.

Collection was passive only: public reports, Google Public DNS (JSON API),
RIPE / ARIN RDAP, passive DNS and VirusTotal metadata read with the author's
own API key. No request was ever sent to actor infrastructure.
"""

# ---------------------------------------------------------------------------
# Metadata
# ---------------------------------------------------------------------------
META = {
    "title_en": "OilAlpha and GuardZoo: Houthi-aligned Android espionage infrastructure, 2022–2026",
    "title_ar": "OilAlpha و GuardZoo: البنية التحتية لتجسس أندرويد المرتبط بالحوثيين، 2022–2026",
    "author_en": "Mijlad Al-Subaie",
    "author_ar": "مجلاد السبيعي",
    "x_handle": "@Al7lhh223",
    "x_url": "https://x.com/Al7lhh223",
    "github": "https://github.com/screem500",
    "repo_url": "https://github.com/screem500/oilalpha-guardzoo-tracking",
    "version": "1.0.0",
    "date": "2026-12-11",
    "tlp": "CLEAR",
    # Observation windows (UTC) on 2026-12-11
    "window_1": "2026-12-11 01:30-02:00 UTC",
    "window_2": "2026-12-11 02:20-02:35 UTC",
    "resolver": "Google Public DNS (dns.google JSON API)",
    # GuardZoo hostnames: first query 01:32 UTC; repeat query 03:13 UTC with a
    # unique random_padding parameter so no cached copy could be returned
    "gz_snapshots": "2026-12-11 01:32 and 03:13 UTC",
    "disclosure": "Reported to No-IP on 2026-12-11 (ticket 1079991); account suspended the same day",
    "release_date": "2026-12-15",
    "followup": "2026-12-12 01:51 UTC",
    # 12-13 December: passive DNS history, RIPE history, naming-pattern hunt, InternetDB
    # 14 December: 2024-2026 samples, servers and hostnames (see the end of this module)
    "updated": "2026-12-15",
    "research_window": "2026-12-12 01:51-02:30 UTC",
    "recheck": "2026-12-13 20:58-21:04 UTC",
    # VirusTotal pivots (the author's own API key, 2026-12-14), Koodous sample
    # pages, and a DNS check of the new hostnames
    "vt_read": "2026-12-14",
    "check_2026": "2026-12-14 20:01-20:04 UTC",
    "revised_utc": "2026-12-15 06:16:18",
}

# ---------------------------------------------------------------------------
# Sources
# ---------------------------------------------------------------------------
SOURCES = {
    "RF2023": {
        "title": "OilAlpha: A Likely Pro-Houthi Group Targeting Entities Across the Arabian Peninsula (CTA-2023-0516)",
        "publisher": "Recorded Future Insikt Group",
        "date": "2023-05-16",
        "url": "https://www.recordedfuture.com/research/oilalpha-likely-pro-houthi-group-targeting-arabian-peninsula",
        "pdf": "https://assets.recordedfuture.com/insikt-report-pdfs/2023/cta-2023-0516.pdf",
    },
    "RF2024": {
        "title": "OilAlpha Malicious Applications Target Humanitarian Aid Groups Operating in Yemen (CTA-2024-0709)",
        "publisher": "Recorded Future Insikt Group",
        "date": "2024-07-09",
        "url": "https://www.recordedfuture.com/research/oilalpha-spyware-used-to-target-humanitarian-aid-groups",
        "pdf": "https://assets.recordedfuture.com/insikt-report-pdfs/2024/cta-2024-0709.pdf",
    },
    "LOOKOUT2024": {
        "title": "Lookout Discovers Houthi Surveillanceware Targeting Middle Eastern Militaries (GuardZoo)",
        "publisher": "Lookout Threat Lab",
        "date": "2024-07-09",
        "url": "https://www.lookout.com/threat-intelligence/guardzoo-houthi-android-surveillanceware",
    },
    "FF2026": {
        "title": "FalconFeeds.io Confirms Pro-Houthi Espionage Group OilAlpha Is Active in 2026 (press release)",
        "publisher": "FalconFeeds.io",
        "date": "2026-09-29",
        "url": "https://www.einpresswire.com/article/946063591/falconfeeds-io-confirms-pro-houthi-espionage-group-oilalpha-is-active-in-2026",
    },
    "GZEE": {
        "title": "GuardZoo Early Evidence (field evidence, January 2022)",
        "publisher": "Mijlad Al-Subaie",
        "date": "2026-06-26",
        "url": "https://github.com/screem500/guardzoo-early-evidence",
    },
    "MNEMONIC": {
        "title": "mnemonic passive DNS, public API v3 (queried 12 December 2026)",
        "publisher": "mnemonic passive DNS",
        "date": "2026-12-12",
        "url": "https://api.mnemonic.no/pdns/v3/",
    },
    "THN2023": {
        "title": "OilAlpha: Emerging Houthi-linked Cyber Threat Targets Arabian Android Users",
        "publisher": "The Hacker News",
        "date": "2023-05-16",
        "url": "https://thehackernews.com/2023/05/oilalpha-emerging-houthi-linked-cyber.html",
    },
    # OilAlpha in 2024-2026
    "VT2026": {
        "title": "VirusTotal file reports, sandbox behaviour, relations and DNS resolution history (read 14 December 2026 with the author's own API key)",
        "publisher": "VirusTotal",
        "date": "2026-12-14",
        "url": "https://www.virustotal.com/",
    },
    "KOODOUS": {
        "title": "Koodous public sample pages (static analysis of the six new samples, viewed 14 December 2026)",
        "publisher": "Koodous",
        "date": "2026-12-14",
        "url": "https://koodous.com/",
    },
    "YW2026": {
        "title": "الباحث يكشف عن تطبيق خبيث ينتحل صفة الملك سلمان ويستهدف اليمنيين.. تجسس واختراق كامل",
        "publisher": "Yemen Window (نافذة اليمن)",
        "date": "2026-05-10",
        "url": "https://www.yemen-window.com/news/219668",
    },
    "ADEN2026": {
        "title": "تطبيق خبيث ينتحل صفة مركز الملك سلمان لاختراق هواتف اليمنيين.. إليك ما يحدث",
        "publisher": "Aden News (عدن نيوز)",
        "date": "2026-05-10",
        "url": "https://adennews.net/174761",
    },
}

# ---------------------------------------------------------------------------
# DNS zone operators (identified from the SOA returned for a random,
# non-existent control label in each zone, window 2)
# ---------------------------------------------------------------------------
ZONE_SOA = {
    "ddns.net": "nf1.no-ip.com",
    "ddns.me": "nf1.no-ip.com",
    "access.ly": "nf1.no-ip.com",
    "mypsx.net": "nf1.no-ip.com",
    "dynns.com": "nf1.no-ip.com",
    "zapto.org": "nf1.no-ip.com",
    "sytes.net": "nf1.no-ip.com",
    "serveftp.com": "nf1.no-ip.com",
    "servegame.com": "nf1.no-ip.com",
}
CONTROL_LABEL = "qz7k4w9x2m8v-control-test"
# A random label under every zone returned NOERROR with an empty answer
# section (NODATA) and the No-IP SOA. A hostname that answers 0.0.0.0 is
# therefore an existing record set to a null address, not a default answer.

# Status vocabulary
RESOLVING = "RESOLVING"        # routable A record returned
NULL_ROUTED = "NULL_ROUTED"    # record exists, answers 0.0.0.0
NO_RECORD = "NO_RECORD"        # NOERROR, empty answer (hostname removed)
NXDOMAIN = "NXDOMAIN"          # registered domain no longer exists

# ---------------------------------------------------------------------------
# OilAlpha (Recorded Future CTA-2023-0516, Appendix A: 32 domains)
# hostname -> (status, answer, ttl, window)
# ---------------------------------------------------------------------------
OA_2023_DOMAINS = {
    "hilan77112.ddns.net": (NULL_ROUTED, "0.0.0.0", 360, 1),
    "87524uyre.ddns.net": (NULL_ROUTED, "0.0.0.0", 360, 2),
    "mylab123321hm.ddns.net": (NULL_ROUTED, "0.0.0.0", 360, 2),
    "musicmatrix.access.ly": (NULL_ROUTED, "0.0.0.0", 360, 2),
    "magtimego.servegame.com": (NULL_ROUTED, "0.0.0.0", 360, 2),
    "77112hilan.ddns.net": (NULL_ROUTED, "0.0.0.0", 360, 2),
    "antahomaar2022.ddns.net": (NULL_ROUTED, "0.0.0.0", 360, 2),
    "djhgurjhwdskh72532.ddns.me": (NULL_ROUTED, "0.0.0.0", 360, 2),
    "ndf236fgh4367h.ddns.net": (NULL_ROUTED, "0.0.0.0", 360, 2),
    "6386hgdsjg8172.ddns.net": (NULL_ROUTED, "0.0.0.0", 360, 2),
    "akjdaks54678sdas.ddns.net": (NULL_ROUTED, "0.0.0.0", 360, 2),
    "7687ytuyt78gfg.ddns.net": (NULL_ROUTED, "0.0.0.0", 360, 2),
    "dhgrshghjrsg0092102.ddns.net": (NULL_ROUTED, "0.0.0.0", 360, 2),
    "hsdg763276jgkjx.ddns.net": (NULL_ROUTED, "0.0.0.0", 360, 2),
    "hm712175206zh.ddns.net": (NULL_ROUTED, "0.0.0.0", 360, 2),
    "yemenofoneofline.ddns.net": (NULL_ROUTED, "0.0.0.0", 360, 2),
    "712175206totot.ddns.net": (NULL_ROUTED, "0.0.0.0", 360, 2),
    "fackyouman123456789.ddns.net": (NULL_ROUTED, "0.0.0.0", 360, 2),
    "2020anekafkark2020.ddns.net": (NULL_ROUTED, "0.0.0.0", 360, 2),
    "ncbyemen2008.ddns.net": (NULL_ROUTED, "0.0.0.0", 360, 2),
    "you7788mtnq.ddns.net": (NO_RECORD, "", None, 2),
    "saudigazette2022yemen.ddns.net": (NULL_ROUTED, "0.0.0.0", 360, 1),
    "bobkkfoundationyemen2022.ddns.net": (NO_RECORD, "", None, 2),
    "moonname2022.ddns.net": (NULL_ROUTED, "0.0.0.0", 360, 2),
    "saaoff33993homhl.ddns.net": (NO_RECORD, "", None, 2),
    "hsgdjh78632.mypsx.net": (NULL_ROUTED, "0.0.0.0", 360, 2),
    "bobm1jgjahsg81.ddns.net": (NULL_ROUTED, "0.0.0.0", 360, 2),
    "manyouhomaar21.ddns.net": (NULL_ROUTED, "0.0.0.0", 360, 2),
    "hjsdg2368gskambv.ddns.net": (NULL_ROUTED, "0.0.0.0", 360, 2),
    "gomnd2873yemnenrc.ddns.net": (NULL_ROUTED, "0.0.0.0", 360, 2),
    "goman239.ddns.net": (NULL_ROUTED, "0.0.0.0", 360, 2),
    "abas1.ddns.net": (NULL_ROUTED, "0.0.0.0", 360, 2),
}

# Recorded Future CTA-2024-0709, Appendix: 18 C2 hostnames + 1 phishing domain
OA_2024_DOMAINS = {
    "carversion.ddns.net": (NULL_ROUTED, "0.0.0.0", 360, 1),
    "ho1hm2.ddns.net": (NULL_ROUTED, "0.0.0.0", 360, 1),
    "ho2hm1.ddns.net": (NULL_ROUTED, "0.0.0.0", 360, 1),
    "ksrversionhid.sytes.net": (NULL_ROUTED, "0.0.0.0", 360, 1),
    "nrcversion.ddns.net": (NULL_ROUTED, "0.0.0.0", 360, 1),
    "nrcversionhid.sytes.net": (NULL_ROUTED, "0.0.0.0", 360, 1),
    "carversionhid.sytes.net": (NULL_ROUTED, "0.0.0.0", 360, 1),
    "ksrversion.ddns.net": (NULL_ROUTED, "0.0.0.0", 360, 1),
    "unsversion.ddns.net": (NULL_ROUTED, "0.0.0.0", 360, 1),
    "unsversionhid.sytes.net": (NULL_ROUTED, "0.0.0.0", 360, 1),
    "ufufw.dynns.com": (NULL_ROUTED, "0.0.0.0", 360, 1),
    "midrmversion.ddns.net": (NULL_ROUTED, "0.0.0.0", 360, 1),
    "golom.dynns.com": (NULL_ROUTED, "0.0.0.0", 360, 1),
    "coldrmversion.ddns.net": (NULL_ROUTED, "0.0.0.0", 360, 1),
    "reportss.serveftp.com": (NULL_ROUTED, "0.0.0.0", 360, 1),
    "hotrmversion.ddns.net": (NULL_ROUTED, "0.0.0.0", 360, 1),
    "sh1177.ddns.net": (NULL_ROUTED, "0.0.0.0", 360, 1),
    "euseus.dynns.com": (NULL_ROUTED, "0.0.0.0", 360, 1),
}
OA_2024_PHISHING = {"kssnew.online": (NXDOMAIN, "", None, 1)}
OA_2024_PORTS = [44414, 44449]

# GuardZoo (Lookout, July 2024). Both snapshots returned the same answer.
GZ_DOMAINS = {
    "wwwgoogl.zapto.org": (RESOLVING, "78.137.67.222", 60, "1+2"),
    "somrasdc.ddns.net": (RESOLVING, "78.137.67.222", 60, "1+2"),
}
GZ_CURRENT_IP = "78.137.67.222"
GZ_CERT_SHA1 = "51a35108b7a2c8d4a199d5c872927ee13d66b4a8"
GZ_URI = "/updateApp?dexfile=classes.dex"

# ---------------------------------------------------------------------------
# Disclosure and follow-up
# ---------------------------------------------------------------------------
NOIP_TICKET = "1079991"
NOIP_EVIDENCE = "takedowns/evidence/noip-1079991.png"
NOIP_EVIDENCE_SHA256 = "e1fcbbdb29f70200e336c196014cb641eb6ba878a2a49d0d4e32d367dd192e55"
# (UTC time, english, arabic)
DISCLOSURE = [
    ("2026-12-11 03:00", "Report sent to No-IP's abuse team (ticket 1079991): the two GuardZoo hostnames and the 47 null-routed OilAlpha hostnames",
     "إرسال البلاغ إلى فريق البلاغات في No-IP (التذكرة 1079991): دوميني GuardZoo وأسماء OilAlpha الـ47 الموجّهة إلى العنوان الفارغ"),
    ("2026-12-11 03:13", "Both GuardZoo hostnames still resolve to 78.137.67.222 (TTL 60)",
     "دومينا GuardZoo ما زالا يشيران إلى 78.137.67.222 (TTL 60)"),
    ("2026-12-11 15:09", "No-IP replies that its investigation is complete and the offending account(s) are suspended",
     "ردّ No-IP بأن التحقيق اكتمل وأن الحساب أو الحسابات المخالفة أُوقفت"),
    ("2026-12-12 01:51", "Both GuardZoo hostnames answer 0.0.0.0 (TTL 360); three sampled OilAlpha hostnames unchanged",
     "دومينا GuardZoo يجيبان بالعنوان 0.0.0.0 (TTL 360)، وثلاثة من أسماء OilAlpha في العيّنة دون تغيير"),
]
# Takedown ledger: every takedown this project requests, with timestamps (UTC)
TAKEDOWNS = [
    {
        "id": "TD-2026-001",
        "cluster": "GuardZoo",
        "targets": "wwwgoogl.zapto.org; somrasdc.ddns.net",
        "provider": "No-IP",
        "channel": "abuse@no-ip.com",
        "ticket": "1079991",
        "evidence": "Lookout 2024; resolving to 78.137.67.222 (YemenNet ADSL) at 2026-12-11 01:32 and 03:13 UTC; provider confirmation takedowns/evidence/noip-1079991.png",
        "reported_utc": "2026-12-11T03:00:00Z",
        "response_utc": "2026-12-11T15:09:00Z",
        "outcome": "Account(s) suspended",
        "verified_utc": "2026-12-12T01:51:00Z",
        "verification": "Google Public DNS with unique random_padding: both hostnames 0.0.0.0, TTL 360",
        "notes": "Same report listed the 47 null-routed OilAlpha hostnames for review",
        "rechecked_utc": "2026-12-13T21:04:00Z",
        "recheck": "Full re-check of 85 names: both hostnames still 0.0.0.0, TTL 360; no other change",
    },
]

# Follow-up resolution, Google Public DNS with a unique random_padding value per
# query (no cached copy possible). hostname -> (status, answer, ttl)
FOLLOWUP = {
    "wwwgoogl.zapto.org": (NULL_ROUTED, "0.0.0.0", 360),
    "somrasdc.ddns.net": (NULL_ROUTED, "0.0.0.0", 360),
    "ksrversion.ddns.net": (NULL_ROUTED, "0.0.0.0", 360),
    "hilan77112.ddns.net": (NULL_ROUTED, "0.0.0.0", 360),
    "golom.dynns.com": (NULL_ROUTED, "0.0.0.0", 360),
}


# ---------------------------------------------------------------------------
# Full re-check before publication, 2026-12-13 20:58-21:04 UTC: every tracked
# hostname and every naming-pattern candidate through Google Public DNS, a
# unique random_padding value per query. Nothing had changed.
# hostname -> (status, answer, ttl)
# ---------------------------------------------------------------------------
RECHECK = {
    "wwwgoogl.zapto.org": (NULL_ROUTED, "0.0.0.0", 360),
    "somrasdc.ddns.net": (NULL_ROUTED, "0.0.0.0", 360),
    "you7788mtnq.ddns.net": (NO_RECORD, "", None),
    "bobkkfoundationyemen2022.ddns.net": (NO_RECORD, "", None),
    "nrcversion.ddns.net": (NULL_ROUTED, "0.0.0.0", 360),
    "kssnew.online": (NXDOMAIN, "", None),
    "musicmatrix.access.ly": (NULL_ROUTED, "0.0.0.0", 360),
    "golom.dynns.com": (NULL_ROUTED, "0.0.0.0", 360),
    "wfpversion.ddns.net": (NO_RECORD, "", None),
    "kkfversionhid.sytes.net": (NO_RECORD, "", None),
    "2020anekafkark2020.ddns.net": (NULL_ROUTED, "0.0.0.0", 360),
    "6386hgdsjg8172.ddns.net": (NULL_ROUTED, "0.0.0.0", 360),
    "712175206totot.ddns.net": (NULL_ROUTED, "0.0.0.0", 360),
    "7687ytuyt78gfg.ddns.net": (NULL_ROUTED, "0.0.0.0", 360),
    "77112hilan.ddns.net": (NULL_ROUTED, "0.0.0.0", 360),
    "87524uyre.ddns.net": (NULL_ROUTED, "0.0.0.0", 360),
    "abas1.ddns.net": (NULL_ROUTED, "0.0.0.0", 360),
    "akjdaks54678sdas.ddns.net": (NULL_ROUTED, "0.0.0.0", 360),
    "antahomaar2022.ddns.net": (NULL_ROUTED, "0.0.0.0", 360),
    "bobm1jgjahsg81.ddns.net": (NULL_ROUTED, "0.0.0.0", 360),
    "carversion.ddns.net": (NULL_ROUTED, "0.0.0.0", 360),
    "carversionhid.sytes.net": (NULL_ROUTED, "0.0.0.0", 360),
    "coldrmversion.ddns.net": (NULL_ROUTED, "0.0.0.0", 360),
    "dhgrshghjrsg0092102.ddns.net": (NULL_ROUTED, "0.0.0.0", 360),
    "djhgurjhwdskh72532.ddns.me": (NULL_ROUTED, "0.0.0.0", 360),
    "euseus.dynns.com": (NULL_ROUTED, "0.0.0.0", 360),
    "fackyouman123456789.ddns.net": (NULL_ROUTED, "0.0.0.0", 360),
    "goman239.ddns.net": (NULL_ROUTED, "0.0.0.0", 360),
    "gomnd2873yemnenrc.ddns.net": (NULL_ROUTED, "0.0.0.0", 360),
    "hilan77112.ddns.net": (NULL_ROUTED, "0.0.0.0", 360),
    "hjsdg2368gskambv.ddns.net": (NULL_ROUTED, "0.0.0.0", 360),
    "hm712175206zh.ddns.net": (NULL_ROUTED, "0.0.0.0", 360),
    "ho1hm2.ddns.net": (NULL_ROUTED, "0.0.0.0", 360),
    "ho2hm1.ddns.net": (NULL_ROUTED, "0.0.0.0", 360),
    "hotrmversion.ddns.net": (NULL_ROUTED, "0.0.0.0", 360),
    "hsdg763276jgkjx.ddns.net": (NULL_ROUTED, "0.0.0.0", 360),
    "hsgdjh78632.mypsx.net": (NULL_ROUTED, "0.0.0.0", 360),
    "ksrversion.ddns.net": (NULL_ROUTED, "0.0.0.0", 360),
    "ksrversionhid.sytes.net": (NULL_ROUTED, "0.0.0.0", 360),
    "magtimego.servegame.com": (NULL_ROUTED, "0.0.0.0", 360),
    "manyouhomaar21.ddns.net": (NULL_ROUTED, "0.0.0.0", 360),
    "midrmversion.ddns.net": (NULL_ROUTED, "0.0.0.0", 360),
    "moonname2022.ddns.net": (NULL_ROUTED, "0.0.0.0", 360),
    "mylab123321hm.ddns.net": (NULL_ROUTED, "0.0.0.0", 360),
    "ncbyemen2008.ddns.net": (NULL_ROUTED, "0.0.0.0", 360),
    "ndf236fgh4367h.ddns.net": (NULL_ROUTED, "0.0.0.0", 360),
    "nrcversionhid.sytes.net": (NULL_ROUTED, "0.0.0.0", 360),
    "reportss.serveftp.com": (NULL_ROUTED, "0.0.0.0", 360),
    "saudigazette2022yemen.ddns.net": (NULL_ROUTED, "0.0.0.0", 360),
    "saaoff33993homhl.ddns.net": (NO_RECORD, "", None),
    "sh1177.ddns.net": (NULL_ROUTED, "0.0.0.0", 360),
    "ufufw.dynns.com": (NULL_ROUTED, "0.0.0.0", 360),
    "unsversion.ddns.net": (NULL_ROUTED, "0.0.0.0", 360),
    "unsversionhid.sytes.net": (NULL_ROUTED, "0.0.0.0", 360),
    "yemenofoneofline.ddns.net": (NULL_ROUTED, "0.0.0.0", 360),
    "wfpversionhid.sytes.net": (NO_RECORD, "", None),
    "unicefversion.ddns.net": (NO_RECORD, "", None),
    "unicefversionhid.sytes.net": (NO_RECORD, "", None),
    "iomversion.ddns.net": (NO_RECORD, "", None),
    "iomversionhid.sytes.net": (NO_RECORD, "", None),
    "unhcrversion.ddns.net": (NO_RECORD, "", None),
    "unhcrversionhid.sytes.net": (NO_RECORD, "", None),
    "icrcversion.ddns.net": (NO_RECORD, "", None),
    "icrcversionhid.sytes.net": (NO_RECORD, "", None),
    "msfversion.ddns.net": (NO_RECORD, "", None),
    "msfversionhid.sytes.net": (NO_RECORD, "", None),
    "whoversion.ddns.net": (NO_RECORD, "", None),
    "whoversionhid.sytes.net": (NO_RECORD, "", None),
    "ochaversion.ddns.net": (NO_RECORD, "", None),
    "ochaversionhid.sytes.net": (NO_RECORD, "", None),
    "ircversion.ddns.net": (NO_RECORD, "", None),
    "ircversionhid.sytes.net": (NO_RECORD, "", None),
    "scfversion.ddns.net": (NO_RECORD, "", None),
    "scfversionhid.sytes.net": (NO_RECORD, "", None),
    "oxfamversion.ddns.net": (NO_RECORD, "", None),
    "oxfamversionhid.sytes.net": (NO_RECORD, "", None),
    "undpversion.ddns.net": (NO_RECORD, "", None),
    "undpversionhid.sytes.net": (NO_RECORD, "", None),
    "kkfversion.ddns.net": (NO_RECORD, "", None),
    "ercversion.ddns.net": (NO_RECORD, "", None),
    "ercversionhid.sytes.net": (NO_RECORD, "", None),
    "masamversion.ddns.net": (NO_RECORD, "", None),
    "masamversionhid.sytes.net": (NO_RECORD, "", None),
    "ncbversion.ddns.net": (NO_RECORD, "", None),
    "ncbversionhid.sytes.net": (NO_RECORD, "", None),
}

# ---------------------------------------------------------------------------
# IP addresses with RDAP enrichment (registration data as of 2026-12-11;
# current registration may differ from the holder at the time of use)
# ip -> (cluster, period, source, registry, netblock, netname, org, cc)
# ---------------------------------------------------------------------------
PTC = "Public Telecommunication Corporation (YemenNet)"
IPS = {
    # OilAlpha 2022-2023 (RF 2023, Appendix A)
    "134.35.217.64": ("OilAlpha", "2022-2023", "RF2023", "RIPE", "134.35.216.0/21", "PTC-YEMENNET-BROAD-POOL03016-28", PTC, "YE"),
    "134.35.1.116": ("OilAlpha", "2022-2023", "RF2023", "RIPE", "134.35.0.0/21", "PTC-YEMENNET-BROAD-POOL03016-1", PTC, "YE"),
    "134.35.2.7": ("OilAlpha", "2022-2023", "RF2023", "RIPE", "134.35.0.0/21", "PTC-YEMENNET-BROAD-POOL03016-1", PTC, "YE"),
    "134.35.11.130": ("OilAlpha", "2022-2023", "RF2023", "RIPE", "134.35.8.0/21", "PTC-YEMENNET-BROAD-POOL03016-2", PTC, "YE"),
    "109.200.165.170": ("OilAlpha", "2022-2023", "RF2023", "RIPE", "109.200.160.0/21", "YEMEN-NET-ADSL-POOL14", PTC, "YE"),
    "134.35.11.141": ("OilAlpha", "2022-2023", "RF2023", "RIPE", "134.35.8.0/21", "PTC-YEMENNET-BROAD-POOL03016-2", PTC, "YE"),
    "134.35.0.119": ("OilAlpha", "2022-2023", "RF2023", "RIPE", "134.35.0.0/21", "PTC-YEMENNET-BROAD-POOL03016-1", PTC, "YE"),
    "134.35.15.220": ("OilAlpha", "2022-2023", "RF2023", "RIPE", "134.35.8.0/21", "PTC-YEMENNET-BROAD-POOL03016-2", PTC, "YE"),
    "134.35.130.126": ("OilAlpha", "2022-2023", "RF2023", "RIPE", "134.35.128.0/21", "PTC-YEMENNET-BROAD-POOL03016-17", PTC, "YE"),
    "134.35.11.92": ("OilAlpha", "2022-2023", "RF2023", "RIPE", "134.35.8.0/21", "PTC-YEMENNET-BROAD-POOL03016-2", PTC, "YE"),
    "134.35.10.61": ("OilAlpha", "2022-2023", "RF2023", "RIPE", "134.35.8.0/21", "PTC-YEMENNET-BROAD-POOL03016-2", PTC, "YE"),
    "134.35.2.3": ("OilAlpha", "2022-2023", "RF2023", "RIPE", "134.35.0.0/21", "PTC-YEMENNET-BROAD-POOL03016-1", PTC, "YE"),
    "134.35.10.166": ("OilAlpha", "2022-2023", "RF2023", "RIPE", "134.35.8.0/21", "PTC-YEMENNET-BROAD-POOL03016-2", PTC, "YE"),
    # OilAlpha 2024 (RF 2024, Appendix)
    "206.189.98.34": ("OilAlpha", "2024", "RF2024", "ARIN", "206.189.0.0/16", "DIGITALOCEAN-206-189-0-0", "DigitalOcean, LLC", "US"),
    "176.123.21.4": ("OilAlpha", "2024", "RF2024", "RIPE", "176.123.16.0/20", "YE-PTC", PTC, "YE"),
    "145.14.156.148": ("OilAlpha", "2024", "RF2024", "RIPE", "145.14.156.0/24", "HOSTINGER-NL", "Hostinger", "NL"),
    "141.255.144.8": ("OilAlpha", "2024", "RF2024", "RIPE", "141.255.144.0/24", "FR-ILS-20250519-DIA", "IELO-LIAZO SERVICES SAS", "FR"),
    "134.122.75.238": ("OilAlpha", "2024", "RF2024", "ARIN", "134.122.0.0/17", "DIGITALOCEAN-134-122-0-0", "DigitalOcean, LLC", "US"),
    "141.255.145.221": ("OilAlpha", "2024", "RF2024", "RIPE", "141.255.145.0/24", "FR-ILS-20250519-1-DIA", "IELO-LIAZO SERVICES SAS", "FR"),
    # OilAlpha, passive DNS (mnemonic, 2026-12-12): hilan77112.ddns.net in 2023,
    # three 2024 hostnames on one DigitalOcean server in Sep-Oct 2024
    "91.109.186.8": ("OilAlpha", "2023-05-18", "MNEMONIC", "RIPE", "91.109.186.0/24", "BGTN-BLOCK7", "IPjetable", "FR"),
    "91.109.176.5": ("OilAlpha", "2023-05-19", "MNEMONIC", "RIPE", "91.109.176.0/24", "BGTN-BLOCK7", "IPjetable", "FR"),
    "134.35.8.23": ("OilAlpha", "2023-05-19", "MNEMONIC", "RIPE", "134.35.8.0/21", "PTC-YEMENNET-BROAD-POOL03016-2", PTC, "YE"),
    "141.255.145.195": ("OilAlpha", "2023-11-20", "MNEMONIC", "RIPE", "141.255.145.0/24", "FR-ILS-20250519-1-DIA", "IELO-LIAZO SERVICES SAS", "FR"),
    "141.255.144.199": ("OilAlpha", "2023-12-03", "MNEMONIC", "RIPE", "141.255.144.0/24", "FR-ILS-20250519-DIA", "IELO-LIAZO SERVICES SAS", "FR"),
    "141.255.144.207": ("OilAlpha", "2023-12-03", "MNEMONIC", "RIPE", "141.255.144.0/24", "FR-ILS-20250519-DIA", "IELO-LIAZO SERVICES SAS", "FR"),
    "141.255.145.58": ("OilAlpha", "2023-12-14", "MNEMONIC", "RIPE", "141.255.145.0/24", "FR-ILS-20250519-1-DIA", "IELO-LIAZO SERVICES SAS", "FR"),
    "142.93.238.243": ("OilAlpha", "2024-04-24 to 2025-06-03", "MNEMONIC", "ARIN", "142.93.0.0/16", "DIGITALOCEAN-142-93-0-0", "DigitalOcean, LLC", "US"),
    # OilAlpha servers in VirusTotal resolution history and sandbox traffic
    # (ARIN RDAP, 2026-12-14); details in OA_SERVERS
    "161.35.64.174": ("OilAlpha", "2025-04-23 to 2025-06-01", "VT2026", "ARIN", "161.35.0.0/16", "DIGITALOCEAN-161-35-0-0", "DigitalOcean, LLC", "US"),
    "152.42.137.44": ("OilAlpha", "2025-11-16 to 2026-06-09", "VT2026", "ARIN", "152.42.128.0/17", "DO-13", "DigitalOcean, LLC", "US"),
    "167.71.7.125": ("OilAlpha", "2025-11-22 to 2026-10-02", "VT2026", "ARIN", "167.71.0.0/16", "DIGITALOCEAN-167-71-0-0", "DigitalOcean, LLC", "US"),
    "159.223.213.115": ("OilAlpha", "2026-09-17 to 2026-10-02", "VT2026", "ARIN", "159.223.0.0/16", "DO-13", "DigitalOcean, LLC", "US"),
    "134.122.52.61": ("OilAlpha", "2025-07-28 to 2025-08-24", "VT2026", "ARIN", "134.122.0.0/17", "DIGITALOCEAN-134-122-0-0", "DigitalOcean, LLC", "US"),
    # GuardZoo, guardzoo-early-evidence: listed from VirusTotal relations, no
    # date given. Passive DNS dates 134.35.5.242 to 2023-10-10.
    "134.35.5.242": ("GuardZoo", "2023-10-10", "GZEE", "RIPE", "134.35.0.0/21", "PTC-YEMENNET-BROAD-POOL03016-1", PTC, "YE"),
    "134.35.9.243": ("GuardZoo", "undated", "GZEE", "RIPE", "134.35.8.0/21", "PTC-YEMENNET-BROAD-POOL03016-2", PTC, "YE"),
    # GuardZoo, passive DNS (mnemonic, 2026-12-12), 2023
    "134.35.5.212": ("GuardZoo", "2023-03-10", "MNEMONIC", "RIPE", "134.35.0.0/21", "PTC-YEMENNET-BROAD-POOL03016-1", PTC, "YE"),
    "134.35.14.112": ("GuardZoo", "2023-04-12", "MNEMONIC", "RIPE", "134.35.8.0/21", "PTC-YEMENNET-BROAD-POOL03016-2", PTC, "YE"),
    "134.35.11.60": ("GuardZoo", "2023-05-09", "MNEMONIC", "RIPE", "134.35.8.0/21", "PTC-YEMENNET-BROAD-POOL03016-2", PTC, "YE"),
    "134.35.0.29": ("GuardZoo", "2023-06-01", "MNEMONIC", "RIPE", "134.35.0.0/21", "PTC-YEMENNET-BROAD-POOL03016-1", PTC, "YE"),
    "134.35.10.76": ("GuardZoo", "2023-06-27", "MNEMONIC", "RIPE", "134.35.8.0/21", "PTC-YEMENNET-BROAD-POOL03016-2", PTC, "YE"),
    "134.35.13.224": ("GuardZoo", "2023-10-22", "MNEMONIC", "RIPE", "134.35.8.0/21", "PTC-YEMENNET-BROAD-POOL03016-2", PTC, "YE"),
    # GuardZoo current A record of both C2 hostnames (this repository)
    "78.137.67.222": ("GuardZoo", "2026-12-11", "THIS", "RIPE", "78.137.64.0/21", "YEMEN-NET-ADSL-POOL26_1", PTC, "YE"),
}

# ---------------------------------------------------------------------------
# Holder of a netblock at the time of use, from the RIPE Database history
# (rest.db.ripe.net .../versions) and current RDAP, 2026-12-12.
# netblock -> dict
# ---------------------------------------------------------------------------
NETBLOCK_HISTORY = {
    "141.255.144.0/24": {"holder": "IPjetable", "org_handle": "ORG-IPJ1-RIPE", "netname": "BGTN-BLOCK4",
                         "descr": "Dynamic IP Pool", "valid_from": "2015-04-17", "valid_to": "2025-05-19",
                         "ripe_version": "3", "now": "FR-ILS-20250519-DIA, IELO-LIAZO (since 2025-05-19)"},
    "141.255.145.0/24": {"holder": "IPjetable", "org_handle": "ORG-IPJ1-RIPE", "netname": "BGTN-BLOCK4",
                         "descr": "Dynamic IP Pool", "valid_from": "2015-04-17", "valid_to": "2025-05-19",
                         "ripe_version": "3", "now": "FR-ILS-20250519-1-DIA, IELO-LIAZO (since 2025-05-19)"},
    "91.109.176.0/24": {"holder": "IPjetable", "org_handle": "ORG-IPJ1-RIPE", "netname": "BGTN-BLOCK7",
                        "descr": "Dynamic IP Pool", "valid_from": "", "valid_to": "current",
                        "ripe_version": "current", "now": "unchanged"},
    "91.109.186.0/24": {"holder": "IPjetable", "org_handle": "ORG-IPJ1-RIPE", "netname": "BGTN-BLOCK7",
                        "descr": "Dynamic IP Pool", "valid_from": "", "valid_to": "current",
                        "ripe_version": "current", "now": "unchanged"},
}
# IPjetable was a French-language commercial VPN service (paid plans, short
# free trial); review sites list it as no longer active. Its "Dynamic IP Pool"
# blocks are VPN exit addresses shared by its customers, not servers.
VPN_HOLDERS = {"IPjetable"}
# Shared web hosting: many unrelated sites on one address
SHARED_HOSTING = {
    "145.14.156.148": "158 names in passive DNS; kssnew.online resolved here from 2023-06-11 to 2024-01-28",
}
# Registration of passive DNS answers that are not in IPS (RDAP, 2026-12-12)
PDNS_HOLDERS = {
    "104.21.67.86": "Cloudflare, Inc. (CLOUDFLARENET, 104.16.0.0/12)",
    "172.67.219.32": "Cloudflare, Inc. (CLOUDFLARENET, 172.64.0.0/13)",
    "2606:4700:3034::6815:4356": "Cloudflare, Inc. (CLOUDFLARENET, 2606:4700::/32)",
    "2606:4700:3034::ac43:db20": "Cloudflare, Inc. (CLOUDFLARENET, 2606:4700::/32)",
    "2a02:4780:8:1025:0:a9c:25fc:2": "Hostinger (HOSTINGER-HOSTING, 2a02:4780:8::/48, NL)",
}

# ---------------------------------------------------------------------------
# Passive DNS, mnemonic public API v3 (api.mnemonic.no/pdns/v3/<query>),
# queried 2026-12-12 during META["research_window"]. Times are UTC.
# (query, cluster, rrtype, answer, first_seen, last_seen, times_seen)
# ---------------------------------------------------------------------------
PDNS = [
    ("wwwgoogl.zapto.org", "GuardZoo", "A", "134.35.5.212", "2023-03-10 00:00:00", "2023-03-10 00:00:00", 1),
    ("wwwgoogl.zapto.org", "GuardZoo", "A", "134.35.14.112", "2023-04-12 14:53:52", "2023-04-12 14:53:52", 1),
    ("wwwgoogl.zapto.org", "GuardZoo", "A", "134.35.11.60", "2023-05-09 10:34:07", "2023-05-09 10:34:07", 1),
    ("wwwgoogl.zapto.org", "GuardZoo", "A", "134.35.0.29", "2023-06-01 13:31:48", "2023-06-01 13:31:48", 1),
    ("wwwgoogl.zapto.org", "GuardZoo", "A", "134.35.5.242", "2023-10-10 18:08:45", "2023-10-10 18:08:45", 1),
    ("somrasdc.ddns.net", "GuardZoo", "A", "134.35.10.76", "2023-06-27 22:32:57", "2023-06-27 22:32:57", 1),
    ("somrasdc.ddns.net", "GuardZoo", "A", "134.35.5.242", "2023-10-10 18:08:46", "2023-10-10 18:09:44", 2),
    ("somrasdc.ddns.net", "GuardZoo", "A", "134.35.13.224", "2023-10-22 19:36:07", "2023-10-22 19:36:07", 1),
    ("hilan77112.ddns.net", "OilAlpha", "A", "91.109.186.8", "2023-05-18 16:17:55", "2023-05-18 16:17:55", 1),
    ("hilan77112.ddns.net", "OilAlpha", "A", "91.109.176.5", "2023-05-19 03:34:57", "2023-05-19 03:34:57", 1),
    ("hilan77112.ddns.net", "OilAlpha", "A", "134.35.8.23", "2023-05-19 17:48:11", "2023-05-20 00:48:04", 2),
    ("hilan77112.ddns.net", "OilAlpha", "A", "141.255.145.195", "2023-11-20 12:31:08", "2023-11-20 12:31:08", 1),
    ("hilan77112.ddns.net", "OilAlpha", "A", "141.255.144.199", "2023-12-03 05:16:07", "2023-12-03 05:16:07", 1),
    ("hilan77112.ddns.net", "OilAlpha", "A", "141.255.144.207", "2023-12-03 07:48:51", "2023-12-03 07:48:51", 1),
    ("hilan77112.ddns.net", "OilAlpha", "A", "141.255.145.58", "2023-12-14 15:41:00", "2023-12-14 15:41:00", 1),
    ("nrcversion.ddns.net", "OilAlpha", "A", "142.93.238.243", "2024-09-20 18:03:03", "2024-09-20 18:03:03", 2),
    ("carversion.ddns.net", "OilAlpha", "A", "142.93.238.243", "2024-09-26 12:46:26", "2024-09-26 12:46:26", 1),
    ("euseus.dynns.com", "OilAlpha", "A", "142.93.238.243", "2024-10-10 12:59:46", "2024-10-10 12:59:46", 1),
    ("kssnew.online", "OilAlpha", "A", "104.21.67.86", "2023-01-22 17:13:01", "2023-01-22 17:13:01", 1),
    ("kssnew.online", "OilAlpha", "A", "172.67.219.32", "2023-01-22 17:13:01", "2023-01-22 17:13:01", 1),
    ("kssnew.online", "OilAlpha", "AAAA", "2606:4700:3034::6815:4356", "2023-01-22 17:13:01", "2023-01-22 17:13:01", 1),
    ("kssnew.online", "OilAlpha", "AAAA", "2606:4700:3034::ac43:db20", "2023-01-22 17:13:01", "2023-01-22 17:13:01", 1),
    ("kssnew.online", "OilAlpha", "A", "145.14.156.148", "2023-06-11 13:29:08", "2024-01-28 09:28:43", 12),
    ("kssnew.online", "OilAlpha", "AAAA", "2a02:4780:8:1025:0:a9c:25fc:2", "2023-06-11 13:29:08", "2024-01-28 09:28:43", 10),
    ("www.kssnew.online", "OilAlpha", "CNAME", "kssnew.online", "2023-06-11 13:29:08", "2023-10-09 12:02:49", 8),
]
# Forward queries that returned no record (object.not.found)
PDNS_NOT_FOUND = [
    "ksrversion.ddns.net", "ksrversionhid.sytes.net", "unsversion.ddns.net", "midrmversion.ddns.net",
    "golom.dynns.com", "reportss.serveftp.com", "sh1177.ddns.net",
]
# Reverse queries (address -> names). Unrelated third-party names are counted,
# not published. (address, cluster, records, finding)
PDNS_REVERSE = [
    ("142.93.238.243", "OilAlpha", 15, "3 OilAlpha hostnames, 2024-09-20 to 2024-10-10; 12 unrelated names 2019-2024, other tenants of the same DigitalOcean address"),
    ("206.189.98.34", "OilAlpha", 4, "No OilAlpha hostname; 4 unrelated names 2019-2022"),
    ("134.122.75.238", "OilAlpha", 3, "No OilAlpha hostname; 3 unrelated names 2020-2022"),
    ("145.14.156.148", "OilAlpha", 158, "Shared web hosting; 158 names; kssnew.online among them (forward lookup)"),
    ("134.35.5.242", "GuardZoo", 2, "Only the two GuardZoo hostnames"),
    ("134.35.5.212", "GuardZoo", 1, "Only wwwgoogl.zapto.org"),
    ("134.35.14.112", "GuardZoo", 1, "Only wwwgoogl.zapto.org"),
    ("134.35.11.60", "GuardZoo", 1, "Only wwwgoogl.zapto.org"),
    ("134.35.0.29", "GuardZoo", 1, "Only wwwgoogl.zapto.org"),
    ("134.35.10.76", "GuardZoo", 1, "Only somrasdc.ddns.net"),
    ("134.35.13.224", "GuardZoo", 1, "Only somrasdc.ddns.net"),
    ("134.35.9.243", "GuardZoo", 1, "No GuardZoo hostname; one unrelated consumer device name on 2024-04-08 (dynamic pool reuse)"),
    ("78.137.67.222", "GuardZoo", 0, "No record"),
]

# ---------------------------------------------------------------------------
# Shodan InternetDB (internetdb.shodan.io/<ip>), 2026-12-12. A 4xx reply is
# what InternetDB returns when it holds no data; 8.8.8.8 is the control.
# (ip, cluster, result, note)
# ---------------------------------------------------------------------------
INTERNETDB = [
    ("8.8.8.8", "control", "ports 53, 443", "Control query: the service answered normally"),
    ("78.137.67.222", "GuardZoo", "no data", "No open port seen in recent Shodan scans; a residential address may block or rotate"),
    ("142.93.238.243", "OilAlpha", "no data", "2024 address; the current tenant is unknown, so the result says nothing about OilAlpha"),
]

# ---------------------------------------------------------------------------
# Naming-pattern hunt. Recorded Future's 2024 list pairs an organisation code
# with a fixed suffix (ksrversion.ddns.net, ksrversionhid.sytes.net, ...).
# tools/hunt_candidates.py and tools/build.py read these.
# ---------------------------------------------------------------------------
HUNT_ORGS = {
    "wfp": "World Food Programme",
    "unicef": "UNICEF (impersonated in 2023)",
    "iom": "International Organization for Migration",
    "unhcr": "UN Refugee Agency",
    "icrc": "International Committee of the Red Cross",
    "msf": "Medecins Sans Frontieres",
    "who": "World Health Organization",
    "ocha": "UN Office for the Coordination of Humanitarian Affairs",
    "irc": "International Rescue Committee",
    "scf": "Save the Children",
    "oxfam": "Oxfam",
    "undp": "UN Development Programme",
    "kkf": "King Khalid Foundation (impersonated in 2023)",
    "erc": "Emirates Red Crescent (impersonated in 2023)",
    "masam": "MASAM demining project (impersonated in 2023)",
    "ncb": "National Commercial Bank (impersonated in 2023)",
}
HUNT_PATTERNS = ["{code}version.ddns.net", "{code}versionhid.sytes.net"]
# Every candidate returned NOERROR with an empty answer through Google Public
# DNS (unique random_padding per query) on 2026-12-12. In these No-IP zones
# that is also what an unregistered name returns (see the zone controls), so
# none of the 32 candidates exists today.
HUNT_RESULT = (NO_RECORD, "", None)

# ---------------------------------------------------------------------------
# File hashes (SHA-256)
# ---------------------------------------------------------------------------
OA_2023_SHA256 = [
    "ad990791d595c149f6770d08be6411b88f9dab2ed56bf61fd274bea2327f17c3",
    "fb6b8cdca2b35c5c0174e1e44b562f73194d9e0e79181fe4e312503b2ce801ec",
    "b0653d049b3e0cadf4a198e3063b0025dd1fdaee70ac3a03b34c248a7dd89890",
    "1f1cdd9acd9e581f538bdefc1ec5f0aebcc57cfccf5a4a9389f35c8741242e32",
    "92420eb9356e103864ba5edcffe98d6a5ecfe13f7580035202dea1a32739b256",
    "8bcc816a517ecdb72e6f97c53c4e40da8d96ebae239eb7f760c29bd943d1b722",
    "b0c54756dd5c53d13be190952fe63c1b9e1989f8673ab549d19035207f01d901",
    "8846b72ed2ecde60b805cfaf5d1f71e34742a18177ff3c4d8d5b9c3f250e153d",
    "2b7d2490bfc4eacd3e5870ae0de92fdb5c1f11a5e8fdc7c07773780c6db038d9",
    "8d07dc0745e57aeb40905a7426fb6515930a1fc7898db0ee93fda55ba085461b",
    "7e6ec9df5e2218b5ad4111059f799e1348c06f98cb0f0742f86aae1875c6fd13",
    "eb8edfd04c0d1e0b03f4629519800c8b043110dbe94a70406c60d5a009f723fe",
    "105d0533e48a7cdda29111f20818958f2d07e7ea0d7d323e59739703e61186c2",
    "f3f3764ee6a0e5b933e95040092e0b348f672aaab273cf8eaaeabca28be5da36",
    "7d21d3dce90408ca530c5e2364495d4f0932cdd23d812e4714e3665c06bfc560",
    "2c2393a061901e13b9fc038bb25ba666fbff25d304c6dec51bac10a46dbd1fe6",
    "48e4533ff3e121fd5e3a514206d3bfdde621d800d319dc7d157041aba06b8399",
    "2028ede216c0cbf803d2d2e07415d0dd44c9d495ed9a3c63ec6645a770ad5443",
    "fbd8551a74d6a7674dcea72fc8eea717c8cb932a22a715360554a91490bdfd6f",
    "41d76e2a672d2815f1dc1ca43f2a716dd4c3f51afad7da1718deadddd52ad5a1",
    "7959471cc0e0e4d7799e2544cd5db455d6bc892e9c2cb680c8a09879a4177222",
]
OA_2024_SHA256 = [
    "bfc0226332978216a1a042c8422fb26073fca4d390c71502a5c505fab38ccb05",
    "8f0bd17f682bdeb169ea0e1012c86a749a6bb466de3bed2feb2ee0e9ead1bcf9",
    "44cb9a9fe1ec9eb0ad20b2bbd6c4081d5c72f4bcad038077cecb4a1d13de46a6",
]
GZ_SHA256 = [
    "d34cd64dea64f1e29534f10c7fe3d504d5d7d825c441fd2fb3b81c2cb56c5971",
    "bb09cf4023bca6fe8e854626641df398a3ce484236c650d790af83b5990b5408",
    "3113eed5c125b4c753f6797e50db3320c907eb80c03a9028286ad1bc1c86fe32",
    "54b126aee7055a5160d118b7b9432cac2c75d91df3b7a9d47edb0068191ed8ed",
    "1a049acb067200157a338398a71ffe1982dd4bfac22973e57dfca73e4d4123e7",
    "7cee417674994a0c1c387d2b3b4af334304a8993e55fc2f688132c1b6860ac6e",
    "81538715609924902a292c7c514a2785b319c10153b3ac9aad4961c236e3f3f8",
    "e3745acfe7b016fe1782bca43c48e7a3a0f3b948d901ce600192e688aa13e9a5",
    "499e04f1ac1380a401f9b38de6cd4a137682fd1ce3557f59ed04cbdf5610b86c",
    "1620663c128aa210cea5a8e4f06ecdbedb7b4d4d15c7518771203485cf201808",
    "7537132ec47e75ab54c0acb327ae2c4a26dc4ef9c2f62fff2e4d610e998a6abd",
    "0fbbf5bca438574f5592ac1f548d5d460ddccb4ad6225087a770b47fb717c427",
    "7896090321f7e45882362aaf99b074f74d571ad8147c9f67de453bf2fde4ee60",
    "7ab1ddc92532d11b6d292e013f88e862dbf24f182c3cdbe836528e3a559096cc",
    "a78251a90a67c766e187fb8978bbd58e981fd635e46935a23ad9ecd86695763a",
    "5daac5f8928f6b51a3a6c7dbc18da3d45ca7ae01462d6b405cc2d8aba9ff3a31",
    "d6389c46229e036547cec2f05e122b88f08ac1fb61703ee4e7c59544a72ef605",
    "f87ef459de739b61a3385f3f5d406d830a77b62aae63db147c0a0fb95b8700cd",
    "ccb0c0019be923da82131df1e78897a5cd0d6b88e6d3953f46a70c9d43282af4",
    "09ef4ce410a10a5e412c05c9885a1d59192a318e42cb36a2ea6081c26de3126e",
    "893e083bc3cf54b64fa25d2b25443315c832f0e51de788ad79ad8f5f356540d9",
]

# Lure file names (context and hunting only)
OA_2023_FILENAMES = [
    "unjobs.apk", "unicef.apk", "KSA-YEMEN.apk", "NRC ES.apk", "KSR HM.apk",
    "WhatsApp.apk", "gi.exe", "yon.exe", "stupdate.exe", "New Client.exe",
    "نقاط الاستلام.apk",
    "خطة تنمية واعمار اليمن.apk",
    "مساعدات مالية الهلال الأحمر الاماراتي.apk",
    "تطبيق استلام ارقام الحوالات الماليه.apk",
    "الخطة العامة المقترحة للدعم اليمن.apk",
    "تواصل العمليات المشتركة.apk",
    "اسماء المستفيدين من الحوالات النقدية لشهر فبراير.apk",
    "صندوق التنميه والاستثمار.apk",
    "استعلام واحصائيات المساعدات النقدية المقدة للنازحين.apk",
    "برنامج الدعم للجمهوريه اليمنيه لشهر ابريل 2022.apk",
]
OA_2024_FILENAMES = ["NRC Business .apk", "المساعدات النقديه.apk"]

# ---------------------------------------------------------------------------
# Timeline (date, cluster, english, arabic, source)
# ---------------------------------------------------------------------------
TIMELINE = [
    ("2019-10", "Oct 2019", "أكتوبر 2019", "GuardZoo", "GuardZoo activity begins", "بداية نشاط GuardZoo", "LOOKOUT2024"),
    ("2022-01", "Jan 2022", "يناير 2022", "GuardZoo", "Field evidence: trojanized AlpineQuest sent over WhatsApp", "دليل ميداني: تطبيق AlpineQuest ملغّم عبر واتساب", "GZEE"),
    ("2022-04", "Apr–May 2022", "أبريل ومايو 2022", "OilAlpha", "First tracked as TAG-41 / TAG-62", "بداية التتبع باسم TAG-41 و TAG-62", "THN2023"),
    ("2022-10", "Oct 2022", "أكتوبر 2022", "GuardZoo", "Lookout discovers GuardZoo", "Lookout تكتشف GuardZoo", "LOOKOUT2024"),
    ("2023-03", "Mar–Oct 2023", "مارس إلى أكتوبر 2023", "GuardZoo", "C2 hostnames rotate across 7 YemenNet addresses", "دومينا التحكم يتنقلان بين 7 عناوين في يمن نت", "MNEMONIC"),
    ("2023-05", "May 2023", "مايو 2023", "OilAlpha", "Recorded Future names OilAlpha", "Recorded Future تطلق اسم OilAlpha", "RF2023"),
    ("2023-05b", "May 2023", "مايو 2023", "OilAlpha", "A C2 hostname points to a YemenNet line instead of a VPN exit", "اسم تحكم يشير لساعات إلى خط يمن نت بدل مخرج VPN", "MNEMONIC"),
    ("2024-06", "Jun–Jul 2024", "يونيو ويوليو 2024", "OilAlpha", "New wave: NRC, CARE and KSrelief lures", "موجة جديدة بطعوم المجلس النرويجي وكير ومركز الملك سلمان", "RF2024"),
    ("2024-07", "Jul 2024", "يوليو 2024", "GuardZoo", "Lookout publishes GuardZoo and its C2 hostnames", "Lookout تنشر GuardZoo ودومينات التحكم", "LOOKOUT2024"),
    ("2024-09", "Sep–Oct 2024", "سبتمبر وأكتوبر 2024", "OilAlpha", "Three 2024 hostnames on one DigitalOcean server", "ثلاثة من دومينات 2024 على خادم واحد في DigitalOcean", "MNEMONIC"),
    ("2024-11", "Nov 2024–Jun 2025", "نوفمبر 2024 إلى يونيو 2025", "OilAlpha", "Four previously unreported builds still call 2024 hostnames", "أربع نسخ لم ترد في التقارير العلنية المذكورة ما زالت تتصل بدومينات 2024", "VT2026"),
    ("2024-12", "Dec 2024–Oct 2025", "ديسمبر 2024 إلى أكتوبر 2025", "OilAlpha", "Hostnames hop between short-lived VPN-like exits", "الدومينات تتنقل بين عناوين قصيرة العمر تشبه مخارج VPN", "VT2026"),
    ("2025-11", "Nov 2025", "نوفمبر 2025", "OilAlpha", "Published hostnames move to DigitalOcean again", "الدومينات المنشورة تنتقل إلى DigitalOcean من جديد", "VT2026"),
    ("2025-12", "Dec 2025–Feb 2026", "ديسمبر 2025 إلى فبراير 2026", "OilAlpha", "2024 hostnames re-pointed to a new server", "نقل دومينات 2024 إلى خادم جديد", "FF2026"),
    ("2026-02", "Feb 2026", "فبراير 2026", "OilAlpha", "Two new builds call 167.71.7.125 (one is the \"Inquiry\" app)", "نسختان جديدتان تتصلان بـ 167.71.7.125 (إحداهما تطبيق \"الاستعلام\")", "VT2026"),
    ("2026-05", "May 2026", "مايو 2026", "OilAlpha", "KSrelief-themed WhatsApp lure (\"Inquiry\")", "طعم واتساب ينتحل مركز الملك سلمان (\"استعلام\")", "FF2026"),
    ("2026-05b", "May 2026", "مايو 2026", "OilAlpha", "Six new hostnames on the same server", "ستة دومينات جديدة على الخادم نفسه", "VT2026"),
    ("2026-08", "18 Aug 2026", "18 أغسطس 2026", "OilAlpha", "wineversion.pointto.us added", "إضافة wineversion.pointto.us", "VT2026"),
    ("2026-09", "Sep 2026", "سبتمبر 2026", "OilAlpha", "FalconFeeds: 47 of 51 domains on two DigitalOcean servers", "رصد FalconFeeds لـ 47 من 51 دومينًا على خادمين في DigitalOcean", "FF2026"),
    ("2026-10", "Early Oct 2026", "أوائل أكتوبر 2026", "OilAlpha", "Hostnames null-routed to 0.0.0.0 (between 2 and 8 Oct)", "توجيه الدومينات إلى 0.0.0.0 (بين 2 و8 أكتوبر)", "VT2026", "good"),
    ("2026-12", "11 Dec 2026", "11 ديسمبر 2026", "OilAlpha", "47 hostnames null-routed to 0.0.0.0, 4 gone", "47 دومينًا تشير إلى 0.0.0.0 و4 لم تعد موجودة", "THIS"),
    ("2026-12", "11 Dec 2026", "11 ديسمبر 2026", "GuardZoo", "Both C2 hostnames still resolve (YemenNet ADSL)", "دومينا التحكم ما زالا يستجيبان من شبكة يمن نت", "THIS"),
    ("2026-12b", "11 Dec 2026", "11 ديسمبر 2026", "GuardZoo", "Reported to No-IP: account suspended 12.2 hours later", "بلاغ إلى No-IP وإيقاف الحساب بعد 12 ساعة و9 دقائق", "THIS", "good"),
    ("2026-12c", "14 Dec 2026", "14 ديسمبر 2026", "OilAlpha", "14 newly documented hostnames and six previously unreported builds", "توثيق 14 دومينًا جديدًا وست نسخ لم ترد في التقارير العلنية المذكورة", "THIS"),
]

# ---------------------------------------------------------------------------
# MITRE ATT&CK for Mobile mapping
# (technique id, name, cluster(s), evidence, source, legacy id in source)
# ---------------------------------------------------------------------------
ATTACK = [
    ("T1660", "Phishing", "both", "WhatsApp lures impersonating aid organisations (OilAlpha) and military or utility apps (GuardZoo)", "RF2023;RF2024;FF2026;LOOKOUT2024", "T1566 (enterprise, RF 2023)"),
    ("T1655.001", "Masquerading: Match Legitimate Name or Location", "both", "Apps named after UNICEF, NRC, KSrelief and others; GuardZoo military-themed apps and a trojanized AlpineQuest", "RF2023;RF2024;LOOKOUT2024;GZEE", ""),
    ("T1624.001", "Event Triggered Execution: Broadcast Receivers", "OilAlpha", "Listed by Recorded Future", "RF2023", "T1402"),
    ("T1636.004", "Protected User Data: SMS Messages", "OilAlpha", "SMS collection and exfiltration", "RF2023;FF2026", "T1412"),
    ("T1636.002", "Protected User Data: Call Log", "OilAlpha", "Call log access", "RF2023", "T1433"),
    ("T1430", "Location Tracking", "both", "GPS tracking, background location permission in the 2026 builds (OilAlpha); device location upload (GuardZoo)", "RF2023;FF2026;VT2026;LOOKOUT2024", ""),
    ("T1420", "File and Directory Discovery", "both", "File discovery (OilAlpha); metadata of all files on the device (GuardZoo)", "RF2023;LOOKOUT2024", ""),
    ("T1421", "System Network Connections Discovery", "OilAlpha", "Listed by Recorded Future", "RF2023", ""),
    ("T1422", "System Network Configuration Discovery", "both", "Network configuration (OilAlpha); carrier and Wi-Fi configuration (GuardZoo)", "RF2023;LOOKOUT2024", ""),
    ("T1426", "System Information Discovery", "GuardZoo", "Device model", "LOOKOUT2024", ""),
    ("T1429", "Audio Capture", "OilAlpha", "Microphone access; RECORD_AUDIO in the 2026 builds; audio recording in the May 2026 warnings", "RF2023;FF2026;VT2026;YW2026", ""),
    ("T1512", "Video Capture", "OilAlpha", "Camera access", "FF2026", ""),
    ("T1616", "Call Control", "OilAlpha", "Call interception", "FF2026", ""),
    ("T1533", "Data from Local System", "GuardZoo", "Photos, documents and KMZ, WPT, RTE, TRK mapping files", "LOOKOUT2024", ""),
    ("T1407", "Download New Code at Runtime", "both", "Staged code loading in 2026 builds (OilAlpha); DEX download from C2 (GuardZoo, deprecated April 2023)", "FF2026;LOOKOUT2024", ""),
    ("T1633", "Virtualization/Sandbox Evasion", "OilAlpha", "Anti-analysis checks in 2026 builds; separate emulator and real-device activities in the 12.48 MB build", "FF2026;VT2026", ""),
    ("T1637", "Dynamic Resolution", "OilAlpha", "Reported for the 2026 activity in public summaries of the FalconFeeds report", "FF2026", ""),
    ("T1437.001", "Application Layer Protocol: Web Protocols", "GuardZoo", "HTTPS to an ASP.NET C2 with a self-signed certificate", "LOOKOUT2024", ""),
    ("T1521", "Encrypted Channel", "OilAlpha", "Listed by Recorded Future", "RF2023", "T1573 (enterprise)"),
    ("T1544", "Ingress Tool Transfer", "OilAlpha", "Listed by Recorded Future", "RF2023", "T1105 (enterprise)"),
    ("T1646", "Exfiltration Over C2 Channel", "GuardZoo", "Collected files uploaded to the C2", "LOOKOUT2024", ""),
    # from VirusTotal and the May 2026 warnings
    ("T1628.001", "Hide Artifacts: Suppress Application Icon", "OilAlpha", "Launcher activity declared with category INFO, so no icon appears (2026 builds); the May 2026 warnings say the icon disappears", "VT2026;YW2026", ""),
    ("T1453", "Abuse Accessibility Features", "OilAlpha", "Accessibility service declared in the KSrelief 'Inquiry' build", "VT2026", ""),
    ("T1418", "Software Discovery", "OilAlpha", "QUERY_ALL_PACKAGES in the 2026 build; the May 2026 warnings report the app list being sent", "VT2026;ADEN2026", ""),
    ("T1406", "Obfuscated Files or Information", "OilAlpha", "Obfuscated, reflection-loaded code in every new build (VirusTotal tags)", "VT2026", ""),
]
# Recorded Future 2023 also lists T1447 (Delete Device Data, deprecated in
# ATT&CK for Mobile) and T1114 (Email Collection, enterprise only). Both are
# kept in attack/mapping.csv as notes and left out of the mobile layer.
ATTACK_NOTES = [
    ("T1447", "Delete Device Data (deprecated)", "OilAlpha", "Listed by Recorded Future in 2023; deprecated in ATT&CK for Mobile, not remapped", "RF2023", "T1447"),
    ("T1114", "Email Collection (enterprise)", "OilAlpha", "Listed by Recorded Future in 2023; enterprise technique, outside the mobile layer", "RF2023", "T1114"),
]


# ===========================================================================
# OilAlpha in 2024-2026 (research of 2026-12-14)
#
# Pivots on VirusTotal from the 18 hostnames of Recorded Future's 2024 list:
# the files that contacted each hostname, its DNS resolution history, and the
# history of every address it used since 2025-12-01; then the file report and
# sandbox behaviour of each sample found. Read on META["vt_read"] with the
# author's own free API key (tools/vt_hunt.py). App labels from Koodous.
# Only derived observations are kept here; raw VirusTotal output is not
# redistributed.
# ===========================================================================

# Zones of the new hostnames, identified as in ZONE_SOA: a random label in
# each zone returned NOERROR, no answer and the No-IP SOA (META["check_2026"]).
ZONE_SOA_2026 = {
    "pointto.us": "nf1.no-ip.com",
    "gotdns.ch": "nf1.no-ip.com",
    "noip.us": "nf1.no-ip.com",
    "mlbfan.org": "nf1.no-ip.com",
    "nhlfan.net": "nf1.no-ip.com",
}

# New C2 hostnames. hostname -> (confidence, basis)
#   high   : the C2 of a sample in a sandbox run
#   medium : on an OilAlpha server in the same weeks as published OilAlpha
#            hostnames, plus a second link (naming habit, history or timing)
OA_2026_DOMAINS = {
    "cqjtzqjtsrtjcqbv.dynns.com": ("high", "C2 of the KSrelief 'Inquiry' sample cc0dc4ea in its sandbox run on 2026-02-22: 167.71.7.125, TCP 11776"),
    "tjqbsrtjcqjtzqjt.access.ly": ("medium", "167.71.7.125 on 2026-05-10; the same 'qjt' letter pattern as the sample's C2 hostname"),
    "ucucw.dynns.com": ("medium", "167.71.7.125 on 2026-05-10, in the same minute as ytreview.sytes.net"),
    "ytreview.sytes.net": ("medium", "167.71.7.125 on 2026-05-10, in the same minute as ucucw.dynns.com"),
    "sfagjrshxbvw.dynns.com": ("medium", "167.71.7.125 on 2026-05-10"),
    "ijbugvrdxesz.dynns.com": ("medium", "167.71.7.125 on 2026-05-18"),
    "ucucw.ddns.net": ("medium", "167.71.7.125 on 2026-05-19; the same label as ucucw.dynns.com in another No-IP zone"),
    "wineversion.pointto.us": ("medium", "IPjetable VPN exit 141.255.145.49 on 2023-11-06 (the VPN OilAlpha used that month), OilAlpha server 142.93.238.243 on 2024-04-24, 167.71.7.125 on 2026-08-18"),
    "dssdf2344332ddsdsfd.ddns.net": ("medium", "YemenNet 134.35.8.241 on 2022-06-13 and 134.35.13.48 on 2023-03-14, like the 2022-2023 OilAlpha hostnames; 159.223.213.115 on 2026-09-22 next to 30 published hostnames"),
    "ho1ho2.noip.us": ("medium", "152.42.137.44 on 2026-04-19; the label follows the published ho1hm2 and ho2hm1"),
    "qjtuqjtqjtzqjtb.access.ly": ("medium", "152.42.137.44 on 2026-04-19, in the same minute as ho1ho2.noip.us; 'qjt' letter pattern"),
    "qjtuqjtqjtzqjtb.dynns.com": ("medium", "152.42.137.44 on 2026-06-09; the same label in a second No-IP zone"),
    "fytgrsfwa.mlbfan.org": ("medium", "152.42.137.44 on 2026-06-09, within two minutes of qjtuqjtqjtzqjtb.dynns.com"),
    "fytsrsfws.nhlfan.net": ("medium", "152.42.137.44 on 2026-06-09, within two minutes of qjtuqjtqjtzqjtb.dynns.com"),
}
# Leads: one weak link only. Watched daily, not blocked.
OA_2026_LEADS = {
    "flightradar24dgsg.gotdns.ch": ("low", "167.71.7.125 on 2026-11-16, six weeks after the OilAlpha hostnames were null-routed; a different naming style; no record on 2026-12-14"),
}

# DNS check of the new hostnames and the lead: Google Public DNS, a unique
# random_padding value per query, META["check_2026"]. hostname -> (status, answer, ttl)
CHECK_2026 = {h: (NULL_ROUTED, "0.0.0.0", 360) for h in OA_2026_DOMAINS}
CHECK_2026["flightradar24dgsg.gotdns.ch"] = (NO_RECORD, "", None)

# OilAlpha servers, 2024-2026. VirusTotal keeps one resolution record per
# hostname and address with a single date, the last time it saw that answer,
# so the dates are last-seen times. Sandbox dates are first-seen times of the
# sample. Registration: ARIN RDAP, 2026-12-14 (IPS below).
OA_SERVERS = {
    "142.93.238.243": dict(
        first="2024-04-24", last="2025-06-03", valid_until="2025-07-01",
        role="c2_historical", status="HISTORICAL", action="context_only", conf="medium",
        comment=("OilAlpha C2 server from at least April 2024 to June 2025: 16 hostnames of Recorded Future's 2024 list "
                 "(VirusTotal, last seen 2024-06-11 to 2024-07-02), three of them again in Sep-Oct 2024 (mnemonic), "
                 "wineversion.pointto.us on 2024-04-24, and three sandbox runs: TCP 11775 in November 2024, TCP 44433 "
                 "in May and June 2025. DigitalOcean; other tenants used the address in 2019-2024")),
    "161.35.64.174": dict(
        first="2025-04-23", last="2025-06-01", valid_until="2025-07-01",
        role="c2_historical", status="HISTORICAL", action="context_only", conf="medium",
        comment=("ho1hm2.ddns.net and ho2hm1.ddns.net (VirusTotal, last seen 2025-04-23 and 2025-05-26); "
                 "sample b73e1c8e connected to TCP 44415 on 2025-06-01. DigitalOcean")),
    "134.122.52.61": dict(
        first="2025-07-28", last="2025-08-24", valid_until="2025-09-30",
        role="c2_historical", status="HISTORICAL", action="context_only", conf="low",
        comment=("ho1hm2.ddns.net and ho2hm1.ddns.net (VirusTotal, last seen 2025-07-28 and 2025-08-24), in the months "
                 "the hostnames hopped between VPN-like exits; a DigitalOcean server or another exit")),
    "152.42.137.44": dict(
        first="2025-11-16", last="2026-06-09", valid_until="2026-07-01",
        role="c2_historical", status="HISTORICAL", action="alert", conf="medium",
        comment=("31 published hostnames (29 of the 2023 list, ho1hm2 and ho2hm1) last seen here 2025-11-16 to 2026-02-07; "
                 "five new hostnames on 2026-04-19 and 2026-06-09. DigitalOcean")),
    "167.71.7.125": dict(
        first="2025-11-22", last="2026-10-02", valid_until="2027-01-31",
        role="c2_2026", status="RECENT", action="block_short_term", conf="high",
        comment=("C2 of both 2026 builds: the KSrelief 'Inquiry' sample through cqjtzqjtsrtjcqbv.dynns.com (TCP 11776) and "
                 "a 12.48 MB build that connects to the address directly (TCP 44455). 14 published 2024 hostnames last seen "
                 "here 2025-11-22 to 2026-10-02, six new hostnames in May 2026, wineversion.pointto.us on 2026-08-18. "
                 "DigitalOcean; unrelated tenants in 2020-2024; may be reassigned")),
    "159.223.213.115": dict(
        first="2026-09-17", last="2026-10-02", valid_until="2027-01-31",
        role="c2_2026", status="RECENT", action="block_short_term", conf="medium",
        comment=("30 published hostnames (29 of the 2023 list and ho1hm2) last seen here 2026-09-17 to 2026-10-02, and "
                 "dssdf2344332ddsdsfd.ddns.net on 2026-09-22; null-routed in early October 2026. DigitalOcean; unrelated "
                 "tenants in 2024; may be reassigned")),
}

# Address blocks of the short-lived addresses of May 2024 to October 2025,
# most of them from December 2024 (ARIN RDAP, 2026-12-14). Each is an ASSIGNMENT to an "Internet
# Security" customer or to the data centre, in Voxility, M247 and DataPacket
# data centres in five countries; six of the seven list the same contact
# domain. The rotation matches VPN exits, as with IPjetable in 2023.
# netblock -> (netname, organisation, country)
ROTATING_NETBLOCKS = {
    "206.123.150.0/24": ("INTERNET-SECURITY-VOXILITY-NL", "Internet Security - NL", "NL"),
    "45.74.6.0/24": ("INTERNET-SECURITY-M247-BE", "Internet Security - BE", "BE"),
    "45.74.0.0/24": ("INTERNET-SHIELD-DATAPACKET-UKL", "Internet Security - GB", "GB"),
    "172.111.150.0/24": ("INTERNET-SECURITY-DATAPACKET-LON", "INTERNET-SECURITY-GB", "GB"),
    "172.94.111.0/24": ("INTERNET-SECURITY-M247-DE", "Internet Security - DE", "DE"),
    "172.111.247.0/24": ("VOXILITY-NL-AMSTERDAM", "VOXILITY-NL", "NL"),
    "172.111.156.0/24": ("INTERNET-SECURITY-M247-FR", "M247-FR", "FR"),
}

# VirusTotal DNS resolution history of the published and new OilAlpha
# hostnames and of the addresses they used (last-seen times, UTC).
# (hostname, address, last_seen_utc)
VT_RESOLUTIONS = [
    ("2020anekafkark2020.ddns.net", "152.42.137.44", "2026-01-28 01:17"),
    ("2020anekafkark2020.ddns.net", "159.223.213.115", "2026-09-22 20:12"),
    ("6386hgdsjg8172.ddns.net", "152.42.137.44", "2025-11-26 13:34"),
    ("6386hgdsjg8172.ddns.net", "159.223.213.115", "2026-10-02 14:56"),
    ("712175206totot.ddns.net", "152.42.137.44", "2026-01-28 05:16"),
    ("712175206totot.ddns.net", "159.223.213.115", "2026-09-22 21:23"),
    ("7687ytuyt78gfg.ddns.net", "152.42.137.44", "2025-11-16 13:02"),
    ("7687ytuyt78gfg.ddns.net", "159.223.213.115", "2026-09-19 20:47"),
    ("77112hilan.ddns.net", "152.42.137.44", "2026-01-08 11:16"),
    ("77112hilan.ddns.net", "159.223.213.115", "2026-09-26 14:33"),
    ("87524uyre.ddns.net", "152.42.137.44", "2026-01-08 11:06"),
    ("87524uyre.ddns.net", "159.223.213.115", "2026-09-30 14:19"),
    ("abas1.ddns.net", "152.42.137.44", "2026-01-23 15:24"),
    ("abas1.ddns.net", "159.223.213.115", "2026-10-02 03:07"),
    ("akjdaks54678sdas.ddns.net", "152.42.137.44", "2026-01-16 09:14"),
    ("akjdaks54678sdas.ddns.net", "159.223.213.115", "2026-09-27 01:17"),
    ("antahomaar2022.ddns.net", "152.42.137.44", "2026-01-08 11:05"),
    ("antahomaar2022.ddns.net", "159.223.213.115", "2026-09-26 17:32"),
    ("bobm1jgjahsg81.ddns.net", "152.42.137.44", "2025-11-26 12:10"),
    ("bobm1jgjahsg81.ddns.net", "159.223.213.115", "2026-09-30 00:13"),
    ("carversion.ddns.net", "45.74.6.49", "2024-05-29 16:33"),
    ("carversion.ddns.net", "142.93.238.243", "2024-07-02 07:01"),
    ("carversion.ddns.net", "206.123.150.9", "2024-12-24 02:46"),
    ("carversion.ddns.net", "167.71.7.125", "2025-11-22 15:29"),
    ("carversion.ddns.net", "0.0.0.0", "2026-10-15 15:18"),
    ("carversionhid.sytes.net", "142.93.238.243", "2024-06-11 22:48"),
    ("coldrmversion.ddns.net", "142.93.238.243", "2024-06-12 15:22"),
    ("cqjtzqjtsrtjcqbv.dynns.com", "167.71.7.125", "2026-02-22 21:47"),
    ("dhgrshghjrsg0092102.ddns.net", "152.42.137.44", "2026-02-07 19:56"),
    ("dhgrshghjrsg0092102.ddns.net", "159.223.213.115", "2026-10-02 03:00"),
    ("djhgurjhwdskh72532.ddns.me", "152.42.137.44", "2025-12-05 14:13"),
    ("djhgurjhwdskh72532.ddns.me", "159.223.213.115", "2026-09-22 22:37"),
    ("dssdf2344332ddsdsfd.ddns.net", "134.35.8.241", "2022-06-13 16:54"),
    ("dssdf2344332ddsdsfd.ddns.net", "134.35.13.48", "2023-03-14 10:49"),
    ("dssdf2344332ddsdsfd.ddns.net", "159.223.213.115", "2026-09-22 21:43"),
    ("dssdf2344332ddsdsfd.ddns.net", "0.0.0.0", "2026-10-31 18:52"),
    ("euseus.dynns.com", "142.93.238.243", "2024-06-12 15:22"),
    ("euseus.dynns.com", "206.123.150.9", "2025-01-08 17:39"),
    ("euseus.dynns.com", "45.74.6.13", "2025-10-03 00:53"),
    ("euseus.dynns.com", "167.71.7.125", "2026-01-10 02:11"),
    ("euseus.dynns.com", "0.0.0.0", "2026-10-21 07:32"),
    ("fackyouman123456789.ddns.net", "152.42.137.44", "2025-12-05 08:28"),
    ("fackyouman123456789.ddns.net", "159.223.213.115", "2026-09-18 06:40"),
    ("flightradar24dgsg.gotdns.ch", "167.71.7.125", "2026-11-16 13:26"),
    ("fytgrsfwa.mlbfan.org", "152.42.137.44", "2026-06-09 08:13"),
    ("fytsrsfws.nhlfan.net", "152.42.137.44", "2026-06-09 08:13"),
    ("golom.dynns.com", "142.93.238.243", "2024-06-12 15:22"),
    ("golom.dynns.com", "172.94.111.190", "2025-01-12 19:44"),
    ("golom.dynns.com", "45.74.6.13", "2025-10-02 09:21"),
    ("golom.dynns.com", "167.71.7.125", "2026-01-08 00:25"),
    ("golom.dynns.com", "0.0.0.0", "2026-10-08 03:58"),
    ("goman239.ddns.net", "152.42.137.44", "2025-12-23 18:24"),
    ("goman239.ddns.net", "159.223.213.115", "2026-09-18 23:17"),
    ("gomnd2873yemnenrc.ddns.net", "152.42.137.44", "2025-11-27 08:19"),
    ("gomnd2873yemnenrc.ddns.net", "159.223.213.115", "2026-10-02 10:30"),
    ("hilan77112.ddns.net", "152.42.137.44", "2026-01-08 10:21"),
    ("hilan77112.ddns.net", "159.223.213.115", "2026-09-30 00:13"),
    ("hjsdg2368gskambv.ddns.net", "152.42.137.44", "2026-01-23 16:19"),
    ("hjsdg2368gskambv.ddns.net", "159.223.213.115", "2026-09-23 10:50"),
    ("hm712175206zh.ddns.net", "152.42.137.44", "2026-01-28 21:19"),
    ("hm712175206zh.ddns.net", "159.223.213.115", "2026-09-19 11:44"),
    ("ho1hm2.ddns.net", "141.255.145.221", "2024-01-28 09:29"),
    ("ho1hm2.ddns.net", "134.122.75.238", "2024-05-07 03:47"),
    ("ho1hm2.ddns.net", "206.189.98.34", "2024-05-27 15:30"),
    ("ho1hm2.ddns.net", "172.111.247.131", "2024-07-01 15:22"),
    ("ho1hm2.ddns.net", "206.123.150.137", "2024-12-03 17:36"),
    ("ho1hm2.ddns.net", "206.123.150.38", "2025-01-04 22:55"),
    ("ho1hm2.ddns.net", "172.111.156.227", "2025-01-30 21:45"),
    ("ho1hm2.ddns.net", "45.74.0.254", "2025-03-02 18:36"),
    ("ho1hm2.ddns.net", "161.35.64.174", "2025-04-23 08:01"),
    ("ho1hm2.ddns.net", "45.74.0.183", "2025-05-12 14:27"),
    ("ho1hm2.ddns.net", "45.74.0.235", "2025-06-22 00:56"),
    ("ho1hm2.ddns.net", "134.122.52.61", "2025-07-28 18:08"),
    ("ho1hm2.ddns.net", "206.123.150.120", "2025-10-01 01:06"),
    ("ho1hm2.ddns.net", "45.74.0.113", "2025-10-26 19:03"),
    ("ho1hm2.ddns.net", "152.42.137.44", "2026-01-09 01:50"),
    ("ho1hm2.ddns.net", "159.223.213.115", "2026-09-24 07:28"),
    ("ho1hm2.ddns.net", "0.0.0.0", "2026-10-24 10:45"),
    ("ho1ho2.noip.us", "152.42.137.44", "2026-04-19 19:39"),
    ("ho2hm1.ddns.net", "141.255.145.221", "2024-01-28 09:29"),
    ("ho2hm1.ddns.net", "134.122.75.238", "2024-05-07 03:47"),
    ("ho2hm1.ddns.net", "172.111.247.131", "2024-07-01 15:40"),
    ("ho2hm1.ddns.net", "206.189.98.34", "2024-07-09 21:05"),
    ("ho2hm1.ddns.net", "206.123.150.66", "2025-02-23 20:34"),
    ("ho2hm1.ddns.net", "45.74.0.39", "2025-02-25 03:35"),
    ("ho2hm1.ddns.net", "161.35.64.174", "2025-05-26 03:05"),
    ("ho2hm1.ddns.net", "134.122.52.61", "2025-08-24 03:15"),
    ("ho2hm1.ddns.net", "152.42.137.44", "2025-11-22 04:07"),
    ("ho2hm1.ddns.net", "0.0.0.0", "2026-10-11 21:28"),
    ("hotrmversion.ddns.net", "142.93.238.243", "2024-06-12 15:22"),
    ("hotrmversion.ddns.net", "167.71.7.125", "2026-01-19 16:14"),
    ("hsdg763276jgkjx.ddns.net", "152.42.137.44", "2026-01-29 00:22"),
    ("hsdg763276jgkjx.ddns.net", "159.223.213.115", "2026-09-22 21:23"),
    ("hsgdjh78632.mypsx.net", "152.42.137.44", "2026-01-24 23:18"),
    ("hsgdjh78632.mypsx.net", "159.223.213.115", "2026-09-17 15:54"),
    ("ijbugvrdxesz.dynns.com", "167.71.7.125", "2026-05-18 21:02"),
    ("ksrversion.ddns.net", "142.93.238.243", "2024-06-12 14:08"),
    ("ksrversion.ddns.net", "206.123.150.195", "2025-06-23 19:38"),
    ("ksrversion.ddns.net", "172.111.150.80", "2025-09-21 20:11"),
    ("ksrversion.ddns.net", "167.71.7.125", "2025-12-20 22:12"),
    ("ksrversion.ddns.net", "0.0.0.0", "2026-10-21 07:19"),
    ("ksrversionhid.sytes.net", "142.93.238.243", "2024-06-12 14:08"),
    ("ksrversionhid.sytes.net", "206.123.150.40", "2025-10-21 21:10"),
    ("ksrversionhid.sytes.net", "167.71.7.125", "2025-12-14 16:07"),
    ("ksrversionhid.sytes.net", "0.0.0.0", "2026-10-17 00:10"),
    ("magtimego.servegame.com", "152.42.137.44", "2025-12-02 02:34"),
    ("magtimego.servegame.com", "159.223.213.115", "2026-09-20 00:40"),
    ("manyouhomaar21.ddns.net", "152.42.137.44", "2026-01-08 11:21"),
    ("manyouhomaar21.ddns.net", "159.223.213.115", "2026-09-18 06:06"),
    ("midrmversion.ddns.net", "142.93.238.243", "2024-06-12 15:22"),
    ("midrmversion.ddns.net", "167.71.7.125", "2026-10-02 16:39"),
    ("moonname2022.ddns.net", "152.42.137.44", "2026-01-16 21:03"),
    ("moonname2022.ddns.net", "159.223.213.115", "2026-09-22 22:19"),
    ("musicmatrix.access.ly", "152.42.137.44", "2026-01-03 11:08"),
    ("musicmatrix.access.ly", "159.223.213.115", "2026-09-22 21:31"),
    ("mylab123321hm.ddns.net", "152.42.137.44", "2026-01-31 15:49"),
    ("mylab123321hm.ddns.net", "159.223.213.115", "2026-10-02 16:41"),
    ("ncbyemen2008.ddns.net", "152.42.137.44", "2026-01-23 15:23"),
    ("ncbyemen2008.ddns.net", "159.223.213.115", "2026-09-22 21:30"),
    ("ndf236fgh4367h.ddns.net", "152.42.137.44", "2025-11-27 14:00"),
    ("ndf236fgh4367h.ddns.net", "159.223.213.115", "2026-10-02 16:02"),
    ("nrcversion.ddns.net", "142.93.238.243", "2024-06-12 14:08"),
    ("nrcversion.ddns.net", "206.123.150.9", "2024-12-28 12:16"),
    ("nrcversion.ddns.net", "206.123.150.195", "2025-06-26 12:37"),
    ("nrcversion.ddns.net", "167.71.7.125", "2026-02-03 11:00"),
    ("nrcversion.ddns.net", "0.0.0.0", "2026-10-31 18:52"),
    ("nrcversionhid.sytes.net", "142.93.238.243", "2024-06-12 14:08"),
    ("nrcversionhid.sytes.net", "206.123.150.9", "2024-12-16 23:15"),
    ("nrcversionhid.sytes.net", "172.94.111.190", "2025-01-11 03:59"),
    ("nrcversionhid.sytes.net", "45.74.6.13", "2025-09-29 00:03"),
    ("nrcversionhid.sytes.net", "167.71.7.125", "2025-12-28 01:10"),
    ("nrcversionhid.sytes.net", "0.0.0.0", "2026-10-09 07:42"),
    ("qjtuqjtqjtzqjtb.access.ly", "152.42.137.44", "2026-04-19 19:39"),
    ("qjtuqjtqjtzqjtb.dynns.com", "152.42.137.44", "2026-06-09 08:15"),
    ("reportss.serveftp.com", "142.93.238.243", "2024-06-12 15:46"),
    ("reportss.serveftp.com", "167.71.7.125", "2026-01-29 03:19"),
    ("reportss.serveftp.com", "0.0.0.0", "2026-10-08 00:12"),
    ("saudigazette2022yemen.ddns.net", "152.42.137.44", "2026-02-03 10:57"),
    ("saudigazette2022yemen.ddns.net", "159.223.213.115", "2026-09-18 13:02"),
    ("sfagjrshxbvw.dynns.com", "167.71.7.125", "2026-05-10 04:17"),
    ("sh1177.ddns.net", "142.93.238.243", "2024-06-12 15:22"),
    ("sh1177.ddns.net", "206.123.150.195", "2025-06-22 21:50"),
    ("sh1177.ddns.net", "172.111.150.80", "2025-09-21 14:05"),
    ("sh1177.ddns.net", "206.123.150.40", "2025-10-31 03:08"),
    ("sh1177.ddns.net", "167.71.7.125", "2026-01-29 06:08"),
    ("sh1177.ddns.net", "0.0.0.0", "2026-10-08 11:17"),
    ("tjqbsrtjcqjtzqjt.access.ly", "167.71.7.125", "2026-05-10 00:53"),
    ("ucucw.ddns.net", "167.71.7.125", "2026-05-19 16:35"),
    ("ucucw.dynns.com", "167.71.7.125", "2026-05-10 00:52"),
    ("ufufw.dynns.com", "142.93.238.243", "2024-06-12 15:22"),
    ("ufufw.dynns.com", "206.123.150.9", "2024-12-16 23:15"),
    ("ufufw.dynns.com", "172.94.111.190", "2025-01-19 01:53"),
    ("ufufw.dynns.com", "45.74.6.13", "2025-10-03 00:24"),
    ("ufufw.dynns.com", "167.71.7.125", "2026-01-14 05:07"),
    ("ufufw.dynns.com", "0.0.0.0", "2026-10-08 11:27"),
    ("unsversion.ddns.net", "142.93.238.243", "2024-06-12 14:08"),
    ("unsversion.ddns.net", "45.74.6.13", "2025-10-01 09:04"),
    ("unsversion.ddns.net", "167.71.7.125", "2025-12-30 10:09"),
    ("unsversion.ddns.net", "0.0.0.0", "2026-10-08 21:37"),
    ("unsversionhid.sytes.net", "142.93.238.243", "2024-06-12 14:08"),
    ("unsversionhid.sytes.net", "206.123.150.195", "2025-06-23 21:52"),
    ("unsversionhid.sytes.net", "172.111.150.80", "2025-09-21 23:09"),
    ("unsversionhid.sytes.net", "167.71.7.125", "2025-12-21 01:13"),
    ("unsversionhid.sytes.net", "0.0.0.0", "2026-10-22 02:01"),
    ("wineversion.pointto.us", "141.255.145.49", "2023-11-06 02:05"),
    ("wineversion.pointto.us", "142.93.238.243", "2024-04-24 20:43"),
    ("wineversion.pointto.us", "167.71.7.125", "2026-08-18 17:25"),
    ("wineversion.pointto.us", "0.0.0.0", "2026-10-18 01:37"),
    ("yemenofoneofline.ddns.net", "152.42.137.44", "2026-01-18 09:09"),
    ("yemenofoneofline.ddns.net", "159.223.213.115", "2026-09-22 23:03"),
    ("ytreview.sytes.net", "167.71.7.125", "2026-05-10 00:52"),
]
# Other names on the same addresses before OilAlpha used them: counted, not
# published. address -> (names, first, last)
VT_UNRELATED = {
    "167.71.7.125": (4, "2020-09-16", "2024-07-31"),
    "159.223.213.115": (3, "2024-06-15", "2024-12-26"),
}
# Addresses whose own resolution history was read (every address a 2024
# hostname used on or after 2025-12-01); the others appear only through the
# history of their hostnames.
VT_PIVOTED = ["152.42.137.44", "167.71.7.125", "159.223.213.115"]
# The switch to 0.0.0.0: the last answer with a real address and the first
# 0.0.0.0 answer in VirusTotal's history (validate.py recomputes both)
NULL_ROUTE_WINDOW = ("2026-10-02 16:41", "2026-10-08 00:12")

# Samples. File facts from VirusTotal, app labels from Koodous. c2 lists
# (hostname or "", address, TCP port) as the sandbox saw them; artefacts are
# files the sample wrote to shared storage (/storage/emulated/0).
OA_VT_SAMPLES = [
    dict(sha256="cc0dc4ea42f9df145327750978b8774df7818aa15e6b6a875ef7eea8397f8c03",
         md5="3b8768ebb72e98362fe88171c0c635dd", sha1="127a889e4593ba20e4b558ae6a8c3d97685ec4b2",
         set="new", first_seen="2026-02-22 21:39", size=9760243, package="com.eevx.smhhcsmu.api",
         version="2.2.1.9api", label="Google ICON", names=["الاستعلام KSR.apk"],
         cert_sha1="785400f303f010c85366e851b0db0b88151c12b5",
         c2=[("cqjtzqjtsrtjcqbv.dynns.com", "167.71.7.125", 11776)],
         artefacts=["/storage/emulated/0/data/AAAxAQBAxAAAAABAYAEAAAAABAYAEAAAAABAYAEAAAAABAYAEA0 to 7"],
         dex=["3be4164e1b9631057361bb8228da71c22732925f7622cf643935ee0b7cbb5caa",
              "df855e0d3e155fb545710252e8419d8515b017723ac1ec443f3d7b97a0275f6a"],
         confidence="high",
         basis="KSrelief 'Inquiry' lure of the May 2026 warnings; C2 on the server that carried 14 published hostnames"),
    dict(sha256="511f6b254216e5593935d08c6472cd673bba624da1fb747fb53e696bf3d173c3",
         md5="a530228692df846d7636d6e3519d7b81", sha1="577b4112687acb3547958b177a35c681905ad60d",
         set="new", first_seen="2026-02-20 00:23", size=12483450, package="com.qmlvmrc.irsvrxg.xora.acrepolo",
         version="2.9.4.4xoraacrepolo", label="VNICTR", names=[],
         cert_sha1="50865a01b336c401adf27867de2e57efe2c92c63",
         c2=[("", "167.71.7.125", 44455)],
         artefacts=["/storage/emulated/0/apps/ijXE8U1T32jXE8U1T32jXE8U1T32jqihWZoXE8U1T32j0 to 7"],
         dex=["ced8ec3394e0caebd02d573fb46691fbb6a1e61da9d4c4fe840800671a1ed6a8",
              "c7c2b5deec6f792e75a6f7c09dd260495723502ab93fcdb8ad66ff2c603a5753"],
         confidence="high",
         basis="Connects to 167.71.7.125 without a DNS lookup; same five runtime modules as the other new samples; the 12.48 MB size FalconFeeds reported"),
    dict(sha256="93e0e3fae8b2eddc70b6e871ce5d1adf2d014263b91a87e183067f4bc1307c05",
         md5="5b1a7cfa4690570c631aad0b7902222d", sha1="8f13468c58ad18330a49adc7ddf1694f12b1b85d",
         set="new", first_seen="2024-11-02 21:24", size=18096489, package="www.preston.net",
         version="4.3.70.34", label="تسهيل2024", names=[],
         cert_sha1="61ed377e85d386a8dfee6b864bd85b0bfaa5af81",
         c2=[("carversion.ddns.net", "142.93.238.243", 11775)],
         artefacts=["/storage/emulated/0/AppData/meta_data0 to 7",
                    "/storage/emulated/0/Config/sys/apps/log/log-2024-11-01.txt"],
         dex=[], confidence="high", basis="C2 carversion.ddns.net from Recorded Future's 2024 list"),
    dict(sha256="8503065cacae330fe595281ed6f668c9c688e4ad69fdf8beb75435f3d64ae037",
         md5="f87a83744c1ec396ef4a849ae892ba86", sha1="b3c0b6a93b2ac788017a7adc15b2e42707cc38ee",
         set="new", first_seen="2025-05-24 00:44", size=2169067, package="com.cscclz.fnbqcdwn",
         version="8.2.2.5", label="Settings", names=[],
         cert_sha1="61ed377e85d386a8dfee6b864bd85b0bfaa5af81",
         c2=[("hotrmversion.ddns.net", "142.93.238.243", 44433)],
         artefacts=["/storage/emulated/0/sysdata/sysinfo0 to 7"],
         dex=[], confidence="high", basis="C2 hotrmversion.ddns.net from Recorded Future's 2024 list"),
    dict(sha256="b73e1c8e7ab105588a2b7675e77d11dc5026e5f14d4f729ed553dfc20d46cab0",
         md5="d6c0394300ed41150add74188ed8ad29", sha1="cfda6b47a33843b26c8bfc98c97e2dda16d4e63b",
         set="new", first_seen="2025-06-01 19:32", size=21326841, package="risk.hospitality.explained",
         version="92.77.57.1", label="Google Service", names=[],
         cert_sha1="61ed377e85d386a8dfee6b864bd85b0bfaa5af81",
         c2=[("ho2hm1.ddns.net", "161.35.64.174", 44415)],
         artefacts=["/storage/emulated/0/Config/sys/apps/log/log-2025-05-31.txt"],
         dex=[], confidence="high", basis="C2 ho2hm1.ddns.net from Recorded Future's 2024 list"),
    dict(sha256="e7e4a01220a172b52c96c14e8eff63ad4f63ff44eb06b24ec54ed25ed541694d",
         md5="1327f06e4a379801dd45ab1a3804c45b", sha1="8f72dde4eb481647cb6dee4f9c9f061e832ef8da",
         set="new", first_seen="2025-06-03 07:10", size=2173191, package="com.sxf.ehktmryb",
         version="3.5.7.2", label="Settings", names=["childapp.apk"],
         cert_sha1="02e46c4d9d4ae4b08f3614c629639eb62e1257d1",
         c2=[("hotrmversion.ddns.net", "142.93.238.243", 44433)],
         artefacts=[], dex=[], confidence="high", basis="C2 hotrmversion.ddns.net from Recorded Future's 2024 list"),
    # published by Recorded Future in 2024; package and certificate from VirusTotal
    dict(sha256="bfc0226332978216a1a042c8422fb26073fca4d390c71502a5c505fab38ccb05",
         md5="f061edcd44da1485fbd398cdb4fecaa8", sha1="660cf1d8f8963d19738bf72464020542b0f601f7",
         set="published", first_seen="2024-01-28 09:15", size=6105550, package="com.inpowerhelp.co",
         version="37.32.18.74", label="", names=["NRC Business .apk"],
         cert_sha1="39c9c1e55a23250f4f1d04c92a9487246ac0d2e0", c2=[], artefacts=[], dex=[],
         confidence="high", basis="Recorded Future 2024"),
    dict(sha256="44cb9a9fe1ec9eb0ad20b2bbd6c4081d5c72f4bcad038077cecb4a1d13de46a6",
         md5="7bf7be6fe91a26626818b7a00c7b25e4", sha1="537f5248e5c2670ea9f16c42ece3c044fcf1eeee",
         set="published", first_seen="2024-05-11 01:26", size=3085986, package="com.quitimias.du",
         version="41.2.35.33", label="", names=["المساعدات النقديه.apk"],
         cert_sha1="e58a55bcfb7e44a0a88dc1743785e6f7a82e34af", c2=[], artefacts=[], dex=[],
         confidence="high", basis="Recorded Future 2024"),
    dict(sha256="8f0bd17f682bdeb169ea0e1012c86a749a6bb466de3bed2feb2ee0e9ead1bcf9",
         md5="468de34b866e9542f1fe58d51d7c9d8a", sha1="b9f6126e52ce0b61389b9595dc115b5ae77e502e",
         set="published", first_seen="2024-05-29 16:25", size=4254304, package="com.orgnimilicareat.ilo",
         version="57.51.37.31", label="", names=[],
         cert_sha1="520a87add5f61b426b7458ef05655267853c008d", c2=[], artefacts=[], dex=[],
         confidence="high", basis="Recorded Future 2024"),
]
OA_PORTS_VT = sorted({port for smp in OA_VT_SAMPLES for _, _, port in smp["c2"]})

# Five files dropped in the sandbox by all six new samples (runtime modules,
# each a small package around one classes.dex). Their prevalence was checked on
# 2026-12-14 19:54 UTC: VirusTotal lists about 6,400 files that dropped each
# one (execution_parents), mostly SpyNote/SpyMax builds named ready.apk and
# lures with no tie to Yemen. They are SpyNote's own modules: they identify
# the family, not OilAlpha, and stay out of every block list.
# sha256 -> (files that dropped it on VirusTotal, size of its classes.dex in bytes)
DROPPED_MODULES = {
    "47bb8e56ea3c98e4a3a8b1e557e8b8d7683683e6657df223907b7c1ef085018f": (6452, 4752),
    "4830f1d48d41c7725686901a2d4f93a8ea722f6160dfecc6815ac85598e361db": (6393, 3796),
    "5468034e8a0355df93f6b070a8025304900219588f6c946f4ad37ba5750a53c0": (6353, 4040),
    "d365285ec8822cc96ffa79d9596e03bb0fef3bcff4d2cf9b890340fec6458459": (6380, 9312),
    "e15552b3ab0824370ff36e1ee461251d72fef39ab75722a56064259049370b3e": (6365, 4008),
}
DROPPED_CHECKED = "2026-12-14 19:54 UTC"

# Windows files whose sandbox runs looked up wineversion.pointto.us on
# 2024-04-24, the evening it pointed to 142.93.238.243. One is named
# XClient.bat, the default client name of the XWorm builder. Low confidence.
# (sha256, first_seen_utc, names, file type)
RELATED_WINDOWS = [
    ("1c209d1c3ffcecc63b3188d3669b4499f68ce3863b2e4c403a3f2095e74937e7", "2024-04-24 20:28", "XClient.bat; sysatem64x.bat", "DOS batch file"),
    ("3cd51d15a92a05171b2bd0a728fa51bd798f8831469b24f628c37abfd4732bf5", "2024-04-24 20:36", "63788bc99f54c00.exe", "Win32 EXE (.NET)"),
    ("5c21ffcc1b77435be29f420529e33a2d6c26db7b9150fc39b5c7a66975d3cd5c", "2024-04-24 20:58", "Output.bat", "DOS batch file"),
]

# Lure and submission file names: (name, source, period)
OA_2026_FILENAMES = [
    ("الاستعلام_KSR_.apk", "YW2026", "2026"),
    ("الاستعلام KSR.apk", "VT2026", "2026"),
    ("childapp.apk", "VT2026", "2025"),
]

# Self-check: files these builds wrote to shared storage (shown as "Internal
# storage" in a file manager). (path, seen in, scope)
DEVICE_ARTEFACTS = [
    ("/storage/emulated/0/Config/sys/apps/log/log-<date>.txt", "93e0e3fa (2024), b73e1c8e (2025)",
     "Daily log of SpyNote-family builds; any SpyNote infection, not only OilAlpha"),
    ("/storage/emulated/0/AppData/meta_data0 to meta_data7", "93e0e3fa (2024)", "Names chosen by this build"),
    ("/storage/emulated/0/sysdata/sysinfo0 to sysinfo7", "8503065c (2025)", "Names chosen by this build"),
    ("/storage/emulated/0/data/AAAxAQBAxAAAAABAYAEA...0 to 7", "cc0dc4ea (2026, KSrelief 'Inquiry')", "Names chosen by this build"),
    ("/storage/emulated/0/apps/ijXE8U1T32j...0 to 7", "511f6b25 (2026)", "Names chosen by this build"),
]

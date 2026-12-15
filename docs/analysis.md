[العربية](analysis.ar.md)

# Sample analysis, code-based YARA and phone checks

Three workflows for people who handle samples or check phones. Every tool is standard-library Python, parses files without running them, and has offline tests in [`tests/`](../tests/).

## 1. Lab setup

- Work inside a virtual machine kept for malware analysis, with no personal accounts and a snapshot to roll back to.
- Keep samples in `samples/`, which git ignores, and never upload them anywhere public.
- Run the tools with `python3 -I` from the repository root, so nothing in the samples folder can be imported as code.

## 2. Get the published samples

The dataset lists 51 SHA-256 hashes: 30 OilAlpha (24 published by Recorded Future and six previously unreported builds documented here) and 21 GuardZoo from Lookout. [`tools/fetch_samples.py`](../tools/fetch_samples.py) checks which of them MalwareBazaar holds and, on request, downloads them.

```
export MB_AUTH_KEY=...                          # free key: https://bazaar.abuse.ch/api/
python3 -I tools/fetch_samples.py               # availability only, writes samples/index.csv
python3 -I tools/fetch_samples.py --download    # also saves samples/<sha256>.zip
```

MalwareBazaar serves each sample as a ZIP encrypted with the password `infected`. The script stores the ZIP as received and never unpacks it; unpack inside the VM with `7z x -pinfected file.zip`.

## 3. Triage a sample

[`tools/apk_triage.py`](../tools/apk_triage.py) reads an APK or DEX file and reports:

- MD5, SHA-1 and SHA-256, and whether the hash is already in this dataset;
- ZIP entries, package name, version and permissions from the binary `AndroidManifest.xml`;
- fingerprints of the v1 signing certificate (`META-INF/*.RSA`, `*.DSA`, `*.EC`), the value MVT calls `app:cert.sha1`, checked against all certificates in the dataset;
- every DEX string, matched against all 67 blocked domains, the URI path, seven known C2 ports and the recorded addresses, plus hostnames, URLs and IPv4 literals found in the code;
- exact matches for the nine known Android package names. Certificate-only, historical-IP-only and port-only matches are reported as supporting evidence, not as a full dataset verdict.

```
python3 -I tools/apk_triage.py samples/unpacked/sample.apk --out report.json --strings strings.txt
```

A strong match with the dataset ties a new sample to a known cluster; new hostnames in `network_strings` are leads for [`hunting/README.md`](../hunting/README.md). Limits: APK Signature Scheme v2 and v3 blocks are not parsed, and packed or encrypted payloads hide their strings until they are unpacked. Defensive limits are 100 MiB for the input, 64 MiB per expanded ZIP entry or DEX, 256 MiB total advertised uncompressed content and 10,000 ZIP entries; oversized input is rejected rather than loaded without bounds.

## 4. Code-based YARA

The rules in [`detection/yara/`](../detection/yara/) match published strings such as C2 hostnames, which operators change. Strings inside the code last longer: class and method names the developers chose, protocol field names, format strings and Arabic interface text. [`tools/yara_from_dex.py`](../tools/yara_from_dex.py) drafts a rule from the strings that a set of samples share:

```
python3 -I tools/yara_from_dex.py --name GuardZoo_code \
    --sample s1.apk --sample s2.apk --sample s3.apk \
    --benign clean1.apk --benign clean2.apk --out guardzoo_code.yar
```

How it chooses strings:

1. Keep strings present in every sample (or a share set by `--min-share`).
2. Drop framework and library classes (`Landroid/`, `Ljava/`, `Lkotlin/`, `Lcom/google/`, `Lokhttp3/` and others), method shorty descriptors, array descriptors and very common names.
3. Drop anything that also appears in the benign samples given with `--benign`.
4. Rank the rest: app-specific class paths, URL or resource paths, format strings and non-ASCII text score higher. Keep the top 12; non-ASCII strings become hex in the DEX's Modified UTF-8 encoding.

The rule matches DEX files (`uint32(0) == 0x0a786564`), so scan extracted `classes*.dex` files or use a scanner that unpacks APKs. Before publishing a drafted rule:

- read every string and remove anything that could occur in ordinary apps;
- test it against a large benign corpus, for example a set of popular apps from the Play Store, and against every known sample of the cluster;
- record in the rule's metadata the hashes it was built from.

## 5. Check a phone with MVT

The Mobile Verification Toolkit (MVT, by Amnesty International's Security Lab) checks Android backups and device extractions against indicators. [`stix/mvt/oilalpha_guardzoo.stix2`](../stix/mvt/oilalpha_guardzoo.stix2) holds 67 domains, 51 hashes and 9 Android package names in the form MVT reads, in two collections, OilAlpha and GuardZoo:

```
mvt-android check-backup --iocs stix/mvt/oilalpha_guardzoo.stix2 /path/to/android/backup/
export MVT_STIX2=/path/to/oilalpha_guardzoo.stix2      # or load it for every run
```

The other `mvt-android` check commands take the same `--iocs` option. The file leaves out IP addresses and lure file names on purpose: residential and VPN addresses and names such as `WhatsApp.apk` would raise false alerts on a phone. A detection is a reason for a full forensic review, not proof on its own; people at risk can ask the [Access Now Digital Security Helpline](https://www.accessnow.org/help/) for help.

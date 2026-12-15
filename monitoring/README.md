[العربية](README.ar.md)

# Daily monitoring

The [dns-watch workflow](../.github/workflows/dns-watch.yml) runs every day at 03:17 UTC on GitHub Actions. It resolves every tracked hostname ([`detection/blocklists/domains.txt`](../detection/blocklists/domains.txt), 67 names), every naming-pattern candidate ([`hunting/candidates.txt`](../hunting/candidates.txt), 32 names) and every lead ([`hunting/leads.txt`](../hunting/leads.txt)) through Google Public DNS, appends the answers to `dns_watch_log.csv` in this folder and commits it. The repository builds its own resolution history this way, one row per name per day.

An issue labelled `dns-watch` opens when:

- a name changes status or answer, for example from `NULL_ROUTED 0.0.0.0` to `RESOLVING`; or
- a name seen for the first time already resolves, which is what a newly registered candidate looks like.

Failed queries are logged as `ERROR` and never compared, so a network hiccup does not open an issue. `last_run.md` holds the summary of the latest run.

## When an issue opens

1. Confirm the change from a second resolver and record the time.
2. Look up the new address in RDAP and passive DNS ([`hunting/README.md`](../hunting/README.md)).
3. If it is live C2, report it to the provider within 24 hours ([`takedowns/README.md`](../takedowns/README.md)) and add the result to the ledger.
4. Close the issue with what was done.

## Run it yourself

```
python3 tools/dns_watch.py --hosts detection/blocklists/domains.txt --hosts hunting/candidates.txt --hosts hunting/leads.txt \
    --log monitoring/dns_watch_log.csv --summary monitoring/last_run.md
```

Standard library only. The watcher never connects to the addresses it learns.

## Limits

- One resolver: Google Public DNS answers from its cache for up to the record's TTL.
- GitHub pauses scheduled workflows in a public repository after 60 days without activity. If that happens, re-enable dns-watch from the Actions tab.
- Daily resolution misses short changes. For tighter coverage run the script from cron every few hours.

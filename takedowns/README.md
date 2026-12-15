# Takedown process and ledger

[العربية](README.ar.md) · [Ledger (CSV)](ledger.csv) · [Repository](../README.md)

Every takedown this project requests is recorded in [`ledger.csv`](ledger.csv): what was reported, to whom, the ticket, when the provider acted and how the result was verified. The first entry, TD-2026-001, took the GuardZoo C2 hostnames offline 12.2 hours after the report. No-IP's own confirmation is preserved in the [evidence record](evidence/README.md), with a cropped screenshot and its SHA-256.

## The five steps

1. **Detect.** A lead comes from the daily DNS watch, hostname-pattern hunting, a field sample or a public report.
2. **Verify, passively.**
   - Resolve the hostname at least twice, 30 minutes or more apart, with a cache-busting parameter on the repeat query.
   - Identify the zone operator from the SOA of a random control label in the same zone, and the address holder from RDAP.
   - Tie the hostname to public reporting or to our own analysis of a sample.
   - Never connect to the address, the C2 panel or the service behind it.
3. **Report within 24 hours of verification.** Write to the operator of the zone or the host (dynamic-DNS provider, hosting provider or registrar) with the evidence, the request to disable, and a request to preserve account records. Use the templates in [`templates/`](templates/).
4. **Confirm.** Record the ticket number. Resolve the hostnames again after the provider replies and once more 24 hours later. Record the outcome even when the provider declines or does not answer.
5. **Publish.** Add a row to `tools/data.py` (`TAKEDOWNS`), rebuild, and note the takedown in the changelog of the next release.

## Ledger fields

| Field | Meaning |
| --- | --- |
| `id` | `TD-YYYY-NNN` |
| `targets` | Hostnames or addresses reported, separated by semicolons |
| `provider`, `channel`, `ticket` | Who received the report, how, and their reference |
| `evidence` | Public sources and our own observations at the time of the report |
| `reported_utc`, `response_utc`, `hours_to_action` | When the report was sent, when the provider acted, and the interval in hours |
| `outcome` | What the provider did, in its own terms where possible |
| `verified_utc`, `verification` | When and how the outcome was confirmed |

## Ground rules

- Only infrastructure that serves malware, phishing or C2, backed by evidence a provider can check.
- Passive verification only.
- No personal data about suspected operators in reports or in this repository. Leads that point to individuals go to the competent authorities, privately.

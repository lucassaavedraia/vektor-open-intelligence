# Local connector contract

Each source has an ID, a type, a local path and an optional explicitly configured target ID. The source ID identifies a stable input; do not reuse an ID for unrelated content. Reads are incremental, bounded, never write to inputs, and reject nonregular files. Each source commits its byte checkpoint with inserts. Copytruncate and replacement with the same header can lead to duplicates or missed bytes; configure rotation that retains old logs, and validate coverage. Current implementation does not chase renamed files.

| Type | Accepted subset | Semantics |
|---|---|---|
| legacy | JSONL `ts, ip, kinds, count, sample_path` | historical recorded block operation, not verified firewall state |
| jsonl | `contracts/event.schema.json` | external ID dedup scoped to source; action none |
| apache / nginx | common or combined log with timezone and conventional request line | HTTP observation; fixed independent path heuristics (four), no action |
| suricata | EVE JSON records with timezone timestamp and src_ip | external alert if event_type is alert; otherwise observation |
| wazuh | JSON alert timestamp and data.srcip | external alert |
| auth | ISO 8601 offset timestamp and sshd Failed password form | authentication failure |

Unsupported formats are counted invalid; absence is not evidence of no threats. `ts` is the analysis reference timestamp: legacy processing time or original source time where available. `observed_at` is nullable, `ingested_at` records local insertion. `operations` is the compatibility name for record count, not a count of blocks in universal sources. Categories are non-additive. `finding_count` differs by connector. External categories are not guessed. Independent path heuristics are narrow and may have false positives. No private detector code is included.

The `SecurityConnector.normalize` Python interface and `Normalized` record are the internal extension starting point. Trusted local entry-point plugins are experimental; a stable public SDK is not yet delivered. Do not run untrusted Python plugins in-process.

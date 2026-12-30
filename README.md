# ndjson-lint

**NDJSON Stream & Batch Atomicity Inspector** — a zero-dependency Cloudflare Worker utility for validating Newline-Delimited JSON (NDJSON) batches against streaming ingestion bounds.

## Features
- **Batch Atomicity Verdict**: Evaluates `ATOMIC_COMMIT` vs `REJECT_BATCH` based on strict JSON object parsing, line-size caps, batch-size caps, and record-count limits.
- **Byte-Offset Diagnostics**: Reports exact line numbers, UTF-8 byte offsets, and byte lengths for every syntax error, non-object record, or oversized line.
- **Streaming Memory & Ring-Buffer Sizing**: Computes p95/max line bytes, recommended power-of-two ring-buffer size, and estimated streaming vs. full-buffered RSS.
- **Schema Drift Detection**: Tracks top-level key coverage across records and flags missing/extra keys relative to the baseline record.
- **Normalized Output**: Emits clean, valid-only NDJSON ready to copy.

## Endpoints
- `GET /` — Interactive dark/light web UI.
- `GET /health` — Health check returning `{"ok":true}`.
- `POST /api/inspect` — Inspects an NDJSON payload.

### Example `POST /api/inspect`
```json
{
  "payload": "{\"ts\":1,\"rps\":3106.09}\n{\"ts\":2,\"rps\":2888.53}",
  "maxLineBytes": 4096,
  "maxBatchBytes": 65536,
  "maxRecords": 1000,
  "strictSchema": false
}
```
const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'"
};

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      ...SECURITY_HEADERS
    }
  });
}

function percentile(sorted, p) {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return sorted[idx];
}

function inspectNdjson(payload, opts) {
  const encoder = new TextEncoder();
  const totalBytes = encoder.encode(payload).length;
  const maxLineBytes = Math.max(64, Math.min(1048576, Number(opts.maxLineBytes) || 4096));
  const maxBatchBytes = Math.max(256, Math.min(10485760, Number(opts.maxBatchBytes) || 65536));
  const maxRecords = Math.max(1, Math.min(50000, Number(opts.maxRecords) || 1000));
  const strictSchema = Boolean(opts.strictSchema);

  const rawLines = payload.split(/\r?\n/);
  const lineLengths = [];
  const issues = [];
  const validLines = [];
  const keyCounts = Object.create(null);
  const parsedObjects = [];

  let byteOffset = 0;
  let emptyLines = 0;
  let validCount = 0;
  let invalidCount = 0;
  let oversizedLines = 0;

  for (let i = 0; i < rawLines.length; i++) {
    const line = rawLines[i];
    const lineNum = i + 1;
    const lineBytes = encoder.encode(line).length;

    if (line.trim() === '') {
      emptyLines++;
      byteOffset += lineBytes + 1;
      continue;
    }

    lineLengths.push(lineBytes);

    if (lineBytes > maxLineBytes) {
      oversizedLines++;
      issues.push({
        line: lineNum,
        byteOffset,
        byteLength: lineBytes,
        severity: 'error',
        code: 'LINE_TOO_LARGE',
        message: `Line exceeds maxLineBytes (${lineBytes} > ${maxLineBytes})`
      });
    }

    try {
      const parsed = JSON.parse(line);
      if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
        invalidCount++;
        issues.push({
          line: lineNum,
          byteOffset,
          byteLength: lineBytes,
          severity: 'error',
          code: 'NON_OBJECT_RECORD',
          message: 'NDJSON record must be a JSON object, got ' + (parsed === null ? 'null' : Array.isArray(parsed) ? 'array' : typeof parsed)
        });
      } else {
        validCount++;
        const keys = Object.keys(parsed).sort();
        for (const k of keys) {
          keyCounts[k] = (keyCounts[k] || 0) + 1;
        }
        parsedObjects.push({ line: lineNum, byteOffset, byteLength: lineBytes, keys });
        validLines.push(JSON.stringify(parsed));
      }
    } catch (err) {
      invalidCount++;
      issues.push({
        line: lineNum,
        byteOffset,
        byteLength: lineBytes,
        severity: 'error',
        code: 'JSON_PARSE_ERROR',
        message: err && err.message ? err.message : 'Invalid JSON syntax'
      });
    }

    byteOffset += lineBytes + 1;
  }

  const nonEmptyCount = validCount + invalidCount;
  if (totalBytes > maxBatchBytes) {
    issues.push({
      line: 0,
      byteOffset: 0,
      byteLength: totalBytes,
      severity: 'error',
      code: 'BATCH_TOO_LARGE',
      message: `Batch size exceeds maxBatchBytes (${totalBytes} > ${maxBatchBytes})`
    });
  }
  if (nonEmptyCount > maxRecords) {
    issues.push({
      line: 0,
      byteOffset: 0,
      byteLength: totalBytes,
      severity: 'error',
      code: 'RECORD_LIMIT_EXCEEDED',
      message: `Record count exceeds maxRecords (${nonEmptyCount} > ${maxRecords})`
    });
  }

  const allKeys = Object.keys(keyCounts).sort();
  const driftWarnings = [];
  if (parsedObjects.length > 1) {
    const baselineKeys = parsedObjects[0].keys;
    const baselineSet = new Set(baselineKeys);
    for (let i = 1; i < parsedObjects.length; i++) {
      const rec = parsedObjects[i];
      const recSet = new Set(rec.keys);
      const missing = baselineKeys.filter(k => !recSet.has(k));
      const extra = rec.keys.filter(k => !baselineSet.has(k));
      if (missing.length > 0 || extra.length > 0) {
        driftWarnings.push({
          line: rec.line,
          byteOffset: rec.byteOffset,
          byteLength: rec.byteLength,
          severity: strictSchema ? 'error' : 'warn',
          code: 'SCHEMA_DRIFT',
          message: `Drift vs line ${parsedObjects[0].line}: ` +
            (missing.length ? `missing [${missing.join(', ')}]` : '') +
            (missing.length && extra.length ? '; ' : '') +
            (extra.length ? `extra [${extra.join(', ')}]` : '')
        });
      }
    }
  }

  const allIssues = issues.concat(driftWarnings);
  const errorCount = allIssues.filter(x => x.severity === 'error').length;
  const warnCount = allIssues.filter(x => x.severity === 'warn').length;
  const atomicVerdict = errorCount === 0 && validCount > 0 ? 'ATOMIC_COMMIT' : 'REJECT_BATCH';

  const sortedLengths = [...lineLengths].sort((a, b) => a - b);
  const minLineBytes = sortedLengths.length ? sortedLengths[0] : 0;
  const maxObservedLineBytes = sortedLengths.length ? sortedLengths[sortedLengths.length - 1] : 0;
  const avgLineBytes = sortedLengths.length ? Math.round(sortedLengths.reduce((a, b) => a + b, 0) / sortedLengths.length) : 0;
  const p95LineBytes = percentile(sortedLengths, 95);

  const recommendedRingBufferBytes = Math.max(4096, Math.pow(2, Math.ceil(Math.log2(Math.max(1024, maxObservedLineBytes * 4)))));
  const estimatedBufferedRssKb = Math.max(1, Math.round((totalBytes * 3.2) / 1024));
  const estimatedStreamRssKb = Math.max(1, Math.round((recommendedRingBufferBytes * 2) / 1024));

  const schemaSummary = allKeys.map(k => ({
    key: k,
    count: keyCounts[k],
    coveragePct: validCount ? Math.round((keyCounts[k] / validCount) * 100) : 0
  }));

  return {
    verdict: atomicVerdict,
    limits: { maxLineBytes, maxBatchBytes, maxRecords, strictSchema },
    metrics: {
      totalBytes,
      totalLines: rawLines.length,
      nonEmptyLines: nonEmptyCount,
      emptyLines,
      validRecords: validCount,
      invalidRecords: invalidCount,
      oversizedLines,
      errorCount,
      warnCount,
      minLineBytes,
      avgLineBytes,
      p95LineBytes,
      maxObservedLineBytes,
      recommendedRingBufferBytes,
      estimatedBufferedRssKb,
      estimatedStreamRssKb
    },
    schema: schemaSummary,
    issues: allIssues.slice(0, 100),
    cleanedNdjson: validLines.join('\n')
  };
}

const HTML = `<!doctype html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ndjson-lint — NDJSON Stream &amp; Batch Atomicity Inspector</title>
<style>
:root {
  --bg: #0b0f17;
  --surface: #121826;
  --surface-2: #1a2234;
  --border: #263147;
  --text: #e6edf7;
  --muted: #93a3bc;
  --accent: #38bdf8;
  --accent-2: #818cf8;
  --ok: #22c55e;
  --warn: #f59e0b;
  --err: #ef4444;
  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  --sans: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
}
[data-theme="light"] {
  --bg: #f4f7fb;
  --surface: #ffffff;
  --surface-2: #eef2f8;
  --border: #d5dfec;
  --text: #0f172a;
  --muted: #52627a;
  --accent: #0284c7;
  --accent-2: #4f46e5;
  --ok: #15803d;
  --warn: #b45309;
  --err: #b91c1c;
}
* { box-sizing: border-box; }
html, body {
  margin: 0;
  padding: 0;
  max-width: 100%;
  overflow-x: hidden;
  background: var(--bg);
  color: var(--text);
  font-family: var(--sans);
  line-height: 1.5;
}
.wrap {
  max-width: 1120px;
  margin: 0 auto;
  padding: 16px;
}
header {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding-bottom: 14px;
  border-bottom: 1px solid var(--border);
  margin-bottom: 16px;
}
.brand { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
.brand h1 { margin: 0; font-size: 1.25rem; letter-spacing: -0.02em; }
.brand p { margin: 0; font-size: 0.85rem; color: var(--muted); }
.actions { display: flex; gap: 8px; flex-wrap: wrap; }
button {
  appearance: none;
  border: 1px solid var(--border);
  background: var(--surface-2);
  color: var(--text);
  padding: 8px 12px;
  border-radius: 8px;
  font-size: 0.85rem;
  font-weight: 600;
  cursor: pointer;
  transition: border-color .15s, transform .05s;
}
button:hover { border-color: var(--accent); }
button:active { transform: translateY(1px); }
button.primary {
  background: var(--accent);
  border-color: var(--accent);
  color: #06131f;
}
.grid {
  display: grid;
  grid-template-columns: 1fr;
  gap: 16px;
}
@media (min-width: 860px) {
  .grid { grid-template-columns: 1.05fr 0.95fr; }
}
.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 14px;
  min-width: 0;
}
.card h2 {
  margin: 0 0 10px 0;
  font-size: 0.95rem;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
.presets {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  margin-bottom: 10px;
}
.presets button { font-size: 0.78rem; padding: 5px 9px; }
textarea {
  width: 100%;
  min-height: 220px;
  resize: vertical;
  background: var(--bg);
  color: var(--text);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 10px;
  font-family: var(--mono);
  font-size: 0.82rem;
  line-height: 1.45;
}
.controls {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 10px;
  margin: 12px 0;
}
@media (min-width: 520px) {
  .controls { grid-template-columns: repeat(3, minmax(0, 1fr)); }
}
.field { display: flex; flex-direction: column; gap: 4px; min-width: 0; }
.field label { font-size: 0.75rem; color: var(--muted); }
.field input[type="number"] {
  width: 100%;
  background: var(--bg);
  color: var(--text);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 6px 8px;
  font-family: var(--mono);
  font-size: 0.82rem;
}
.toggle-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
  margin-top: 8px;
}
.check { display: flex; align-items: center; gap: 6px; font-size: 0.84rem; cursor: pointer; }
.badge {
  display: inline-flex;
  align-items: center;
  padding: 3px 9px;
  border-radius: 999px;
  font-size: 0.75rem;
  font-weight: 700;
  font-family: var(--mono);
}
.badge.ok { background: rgba(34,197,94,0.16); color: var(--ok); border: 1px solid rgba(34,197,94,0.35); }
.badge.err { background: rgba(239,68,68,0.16); color: var(--err); border: 1px solid rgba(239,68,68,0.35); }
.badge.warn { background: rgba(245,158,11,0.16); color: var(--warn); border: 1px solid rgba(245,158,11,0.35); }
.stats {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 8px;
  margin-bottom: 12px;
}
@media (min-width: 520px) {
  .stats { grid-template-columns: repeat(3, minmax(0, 1fr)); }
}
.stat {
  background: var(--surface-2);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 8px 10px;
  min-width: 0;
}
.stat .k { font-size: 0.72rem; color: var(--muted); }
.stat .v { font-family: var(--mono); font-size: 0.95rem; font-weight: 700; margin-top: 2px; word-break: break-word; }
.list {
  display: flex;
  flex-direction: column;
  gap: 6px;
  max-height: 230px;
  overflow-y: auto;
}
.item {
  background: var(--bg);
  border: 1px solid var(--border);
  border-left: 3px solid var(--err);
  border-radius: 6px;
  padding: 7px 9px;
  font-size: 0.8rem;
  word-break: break-word;
}
.item.warn { border-left-color: var(--warn); }
.item .meta { font-family: var(--mono); font-size: 0.73rem; color: var(--muted); }
.schema-chips {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  margin-top: 8px;
}
.chip {
  background: var(--surface-2);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 3px 8px;
  font-family: var(--mono);
  font-size: 0.75rem;
}
.clean-box { margin-top: 12px; }
.clean-box pre {
  margin: 6px 0 0 0;
  background: var(--bg);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 9px;
  font-family: var(--mono);
  font-size: 0.76rem;
  max-height: 150px;
  overflow: auto;
  white-space: pre-wrap;
  word-break: break-all;
}
.muted { color: var(--muted); font-size: 0.82rem; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand">
      <h1>ndjson-lint</h1>
      <p>NDJSON Stream &amp; Batch Atomicity Inspector</p>
    </div>
    <div class="actions">
      <button id="themeBtn" type="button">Toggle Theme</button>
    </div>
  </header>

  <div class="grid">
    <section class="card">
      <h2><span>Payload Input</span><span class="muted" id="liveBytes">0 B</span></h2>
      <div class="presets">
        <button type="button" data-preset="valid">Valid Telemetry</button>
        <button type="button" data-preset="broken">Malformed Batch</button>
        <button type="button" data-preset="drift">Schema Drift</button>
        <button type="button" data-preset="oversized">Oversized Line</button>
      </div>
      <textarea id="payload" spellcheck="false" aria-label="NDJSON payload"></textarea>
      <div class="controls">
        <div class="field">
          <label for="maxLineBytes">Max Line (B)</label>
          <input id="maxLineBytes" type="number" value="4096" min="64" max="1048576">
        </div>
        <div class="field">
          <label for="maxBatchBytes">Max Batch (B)</label>
          <input id="maxBatchBytes" type="number" value="65536" min="256" max="10485760">
        </div>
        <div class="field">
          <label for="maxRecords">Max Records</label>
          <input id="maxRecords" type="number" value="1000" min="1" max="50000">
        </div>
      </div>
      <div class="toggle-row">
        <label class="check"><input id="strictSchema" type="checkbox"> Fail batch on schema drift</label>
        <button id="inspectBtn" class="primary" type="button">Inspect Batch</button>
      </div>
    </section>

    <section class="card">
      <h2>
        <span>Atomicity &amp; Bounds</span>
        <span id="verdictBadge" class="badge ok">READY</span>
      </h2>
      <div class="stats" id="statsGrid">
        <div class="stat"><div class="k">Valid / Total</div><div class="v" id="sValid">-</div></div>
        <div class="stat"><div class="k">Payload Size</div><div class="v" id="sBytes">-</div></div>
        <div class="stat"><div class="k">p95 / Max Line</div><div class="v" id="sP95">-</div></div>
        <div class="stat"><div class="k">Ring Buffer</div><div class="v" id="sRing">-</div></div>
        <div class="stat"><div class="k">Stream RSS Est</div><div class="v" id="sStreamRss">-</div></div>
        <div class="stat"><div class="k">Buffered RSS Est</div><div class="v" id="sBufRss">-</div></div>
      </div>

      <div>
        <strong style="font-size:0.84rem;">Issues &amp; Byte Offsets</strong>
        <div class="list" id="issuesList" style="margin-top:6px;">
          <div class="muted">Run inspection to see line-level diagnostics.</div>
        </div>
      </div>

      <div style="margin-top:12px;">
        <strong style="font-size:0.84rem;">Schema Key Coverage</strong>
        <div class="schema-chips" id="schemaChips"><span class="muted">No records parsed yet.</span></div>
      </div>

      <div class="clean-box">
        <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;">
          <strong style="font-size:0.84rem;">Normalized Valid NDJSON</strong>
          <button id="copyBtn" type="button" style="padding:4px 8px;font-size:0.75rem;">Copy</button>
        </div>
        <pre id="cleanedOut"></pre>
      </div>
    </section>
  </div>
</div>

<script>
const PRESETS = {
  valid: [
    '{"ts":1710000001,"svc":"ingest-go","rps":3106.09,"p95_ms":2.67,"rss_kb":11056}',
    '{"ts":1710000002,"svc":"ingest-go","rps":2888.53,"p95_ms":2.80,"rss_kb":11364}',
    '{"ts":1710000003,"svc":"ledger-go","rps":3678.09,"p95_ms":2.14,"rss_kb":10912}'
  ].join('\n'),
  broken: [
    '{"ts":1710000001,"svc":"ingest-go","rps":3106.09}',
    '{"ts":1710000002,"svc":"ingest-js","rps":1106.42,}',
    '["not","an","object"]',
    '{"ts":1710000004,"svc":"ingest-go","rps":2990.11}'
  ].join('\n'),
  drift: [
    '{"ts":1710000001,"svc":"edge-01","p95_ms":2.67,"status":200}',
    '{"ts":1710000002,"svc":"edge-01","p95_ms":2.81,"status":200,"region":"iad"}',
    '{"ts":1710000003,"svc":"edge-01","status":503}'
  ].join('\n'),
  oversized: [
    '{"ts":1710000001,"svc":"ring-buf","note":"ok"}',
    JSON.stringify({ ts: 1710000002, svc: 'ring-buf', blob: 'x'.repeat(5000) })
  ].join('\n')
};

const $ = id => document.getElementById(id);
const payloadEl = $('payload');

function updateLiveBytes() {
  const bytes = new TextEncoder().encode(payloadEl.value).length;
  $('liveBytes').textContent = bytes.toLocaleString() + ' B';
}

async function runInspect() {
  const btn = $('inspectBtn');
  btn.disabled = true;
  btn.textContent = 'Inspecting...';
  try {
    const res = await fetch('/api/inspect', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        payload: payloadEl.value,
        maxLineBytes: Number($('maxLineBytes').value),
        maxBatchBytes: Number($('maxBatchBytes').value),
        maxRecords: Number($('maxRecords').value),
        strictSchema: $('strictSchema').checked
      })
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Request failed');
    renderResult(data);
  } catch (err) {
    $('verdictBadge').className = 'badge err';
    $('verdictBadge').textContent = 'ERROR';
    $('issuesList').innerHTML = '<div class="item">' + escapeHtml(err.message) + '</div>';
  } finally {
    btn.disabled = false;
    btn.textContent = 'Inspect Batch';
  }
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function renderResult(data) {
  const m = data.metrics;
  const badge = $('verdictBadge');
  badge.textContent = data.verdict;
  badge.className = 'badge ' + (data.verdict === 'ATOMIC_COMMIT' ? 'ok' : 'err');

  $('sValid').textContent = m.validRecords + ' / ' + m.nonEmptyLines;
  $('sBytes').textContent = m.totalBytes.toLocaleString() + ' B';
  $('sP95').textContent = m.p95LineBytes + ' / ' + m.maxObservedLineBytes + ' B';
  $('sRing').textContent = (m.recommendedRingBufferBytes / 1024).toFixed(1) + ' KB';
  $('sStreamRss').textContent = m.estimatedStreamRssKb + ' KB';
  $('sBufRss').textContent = m.estimatedBufferedRssKb + ' KB';

  const issuesEl = $('issuesList');
  if (!data.issues.length) {
    issuesEl.innerHTML = '<div class="muted">Zero errors or warnings. Safe for atomic batch commit.</div>';
  } else {
    issuesEl.innerHTML = data.issues.map(it => {
      const cls = it.severity === 'warn' ? 'item warn' : 'item';
      const loc = it.line > 0 ? ('Line ' + it.line + ' @ byte ' + it.byteOffset + ' (' + it.byteLength + ' B)') : 'Batch-level';
      return '<div class="' + cls + '"><div class="meta">[' + escapeHtml(it.code) + '] ' + escapeHtml(loc) + '</div><div>' + escapeHtml(it.message) + '</div></div>';
    }).join('');
  }

  const chipsEl = $('schemaChips');
  if (!data.schema.length) {
    chipsEl.innerHTML = '<span class="muted">No valid JSON objects parsed.</span>';
  } else {
    chipsEl.innerHTML = data.schema.map(s => '<span class="chip">' + escapeHtml(s.key) + ' ' + s.coveragePct + '%</span>').join('');
  }

  $('cleanedOut').textContent = data.cleanedNdjson || '(empty)';
}

document.querySelectorAll('[data-preset]').forEach(btn => {
  btn.addEventListener('click', () => {
    payloadEl.value = PRESETS[btn.dataset.preset] || '';
    updateLiveBytes();
    runInspect();
  });
});

payloadEl.addEventListener('input', updateLiveBytes);
$('inspectBtn').addEventListener('click', runInspect);
$('themeBtn').addEventListener('click', () => {
  const root = document.documentElement;
  root.dataset.theme = root.dataset.theme === 'dark' ? 'light' : 'dark';
});
$('copyBtn').addEventListener('click', async () => {
  const text = $('cleanedOut').textContent;
  if (!text || text === '(empty)') return;
  try {
    await navigator.clipboard.writeText(text);
    $('copyBtn').textContent = 'Copied';
    setTimeout(() => { $('copyBtn').textContent = 'Copy'; }, 1200);
  } catch (_) {}
});

payloadEl.value = PRESETS.valid;
updateLiveBytes();
runInspect();
</script>
</body>
</html>`;

export default {
  async fetch(request) {
    const url = new URL(request.url);

    if (request.method === 'GET' && url.pathname === '/health') {
      return jsonResponse({ ok: true });
    }

    if (request.method === 'GET' && url.pathname === '/') {
      return new Response(HTML, {
        status: 200,
        headers: {
          'Content-Type': 'text/html; charset=utf-8',
          ...SECURITY_HEADERS
        }
      });
    }

    if (request.method === 'POST' && url.pathname === '/api/inspect') {
      try {
        const body = await request.json();
        if (!body || typeof body.payload !== 'string') {
          return jsonResponse({ error: 'Request JSON must include a string "payload" field.' }, 400);
        }
        if (body.payload.length > 2000000) {
          return jsonResponse({ error: 'Payload exceeds 2MB edge inspection limit.' }, 413);
        }
        const result = inspectNdjson(body.payload, body);
        return jsonResponse(result, 200);
      } catch (_) {
        return jsonResponse({ error: 'Invalid JSON request body.' }, 400);
      }
    }

    return jsonResponse({ error: 'Not Found' }, 404);
  }
};
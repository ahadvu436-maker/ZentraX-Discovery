"use client";

import { FormEvent, useCallback, useState } from "react";

type Scan = { scan_id: string; status: string; scope?: string[]; created_at?: string };
type Finding = { id?: string; severity: string; title: string; description?: string; recommendation?: string; evidence?: unknown };
type Dashboard = {
  scan: Scan;
  summary: {
    asset_count: number; dependency_count: number; finding_count: number;
    severity_counts: Record<string, number>;
    asset_type_counts: Record<string, number>;
    provider_counts: Record<string, number>;
  };
  findings: Finding[];
  limitations: string[];
};

const severityOrder = ["critical", "high", "medium", "low", "info"];

export default function DashboardPage() {
  const [apiKey, setApiKey] = useState("");
  const [scans, setScans] = useState<Scan[]>([]);
  const [selectedId, setSelectedId] = useState("");
  const [data, setData] = useState<Dashboard | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [connected, setConnected] = useState(false);

  const headers = useCallback(() => ({ "x-api-key": apiKey }), [apiKey]);

  const loadDashboard = useCallback(async (scanId: string, key = apiKey) => {
    if (!scanId) return;
    const response = await fetch(`/api/scans/${encodeURIComponent(scanId)}/dashboard`, {
      headers: { "x-api-key": key }, cache: "no-store",
    });
    const body = await response.json();
    if (!response.ok) throw new Error(body.detail || `Dashboard request failed (${response.status})`);
    setData(body as Dashboard);
    setSelectedId(scanId);
  }, [apiKey]);

  async function connect(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true); setError(""); setData(null);
    try {
      const response = await fetch("/api/scans", { headers: headers(), cache: "no-store" });
      const body = await response.json();
      if (!response.ok) throw new Error(body.detail || `Could not load scans (${response.status})`);
      if (!Array.isArray(body)) throw new Error("Unexpected scan-list response.");
      setScans(body as Scan[]);
      setConnected(true);
      if (body.length) await loadDashboard(body[0].scan_id, apiKey);
      else { setSelectedId(""); setData(null); }
    } catch (err) {
      setConnected(false);
      setError(err instanceof Error ? err.message : "Connection failed.");
    } finally { setBusy(false); }
  }

  async function chooseScan(scanId: string) {
    setBusy(true); setError("");
    try { await loadDashboard(scanId); }
    catch (err) { setError(err instanceof Error ? err.message : "Could not load scan."); }
    finally { setBusy(false); }
  }

  function disconnect() {
    setApiKey(""); setScans([]); setSelectedId(""); setData(null);
    setConnected(false); setError("");
  }

  const summary = data?.summary;
  const totalSeverity = summary ? severityOrder.reduce((sum, key) => sum + (summary.severity_counts[key] || 0), 0) : 0;

  return (
    <main className="shell">
      <aside className="sidebar">
        <div className="brand"><span className="brand-mark">ZX</span><span>ZENTRAX <b>DISCOVERY</b></span></div>
        <div className="side-label">WORKSPACE</div>
        <div className="nav-item active"><span>◫</span> Overview</div>
        <div className="nav-item muted"><span>⌁</span> Infrastructure map <small>Planned</small></div>
        <div className="nav-item muted"><span>◈</span> Risk findings</div>
        <div className="side-bottom"><span className="status-dot" /> READ-ONLY MODE</div>
      </aside>

      <section className="main">
        <header className="topbar">
          <div><div className="eyebrow">SECURITY & RESILIENCE</div><h1>Infrastructure overview</h1></div>
          <div className="top-actions"><span className="environment"><i /> {connected ? "API connected" : "Not connected"}</span>{connected && <button className="ghost-button" onClick={disconnect}>Disconnect</button>}</div>
        </header>

        {!connected && <section className="connect-panel">
          <div><div className="eyebrow">TENANT CONNECTION</div><h2>Connect to your Discovery API</h2><p>Enter the tenant API key to view scans you are authorized to access. The key stays in page memory and is cleared when you disconnect or refresh.</p></div>
          <form onSubmit={connect} className="connect-form">
            <label htmlFor="api-key">Tenant API key</label>
            <input id="api-key" type="password" autoComplete="off" value={apiKey} onChange={e => setApiKey(e.target.value)} placeholder="Paste tenant API key" required />
            <button className="primary-button" disabled={busy || !apiKey.trim()}>{busy ? "Connecting…" : "Connect securely"} <span>→</span></button>
          </form>
        </section>}

        {error && <div className="error-banner" role="alert"><b>Unable to load data</b><span>{error}</span></div>}

        {connected && <div className="toolbar">
          <div><span className="eyebrow">SCAN RECORD</span><strong>{scans.length} scan{scans.length === 1 ? "" : "s"} available</strong></div>
          <select aria-label="Select scan" value={selectedId} onChange={e => chooseScan(e.target.value)} disabled={busy || scans.length === 0}>
            {scans.length === 0 && <option value="">No scans available</option>}
            {scans.map(scan => <option key={scan.scan_id} value={scan.scan_id}>{scan.scan_id.slice(0, 8)} · {scan.status}</option>)}
          </select>
        </div>}

        {!connected && !error && <div className="empty-state"><div className="empty-icon">⌁</div><h2>Your evidence, in one view.</h2><p>Connect a tenant account to inspect authorized discovery scans, mapped dependencies and risk evidence.</p></div>}

        {connected && !data && !busy && <div className="empty-state"><div className="empty-icon">◌</div><h2>No scan records yet</h2><p>When an authorized scan is available for this tenant, its results will appear here.</p></div>}

        {busy && <div className="loading-line">Loading tenant-scoped scan data…</div>}

        {data && summary && <>
          <div className="scan-meta"><span>SCAN <b>{data.scan.scan_id}</b></span><span>STATUS <b className="status-text">{data.scan.status}</b></span><span>CREATED <b>{data.scan.created_at ? new Date(data.scan.created_at).toLocaleString() : "Not supplied"}</b></span></div>
          <section className="metric-grid">
            <Metric label="Discovered assets" value={summary.asset_count} note="Within approved scope" icon="◫" />
            <Metric label="Dependencies mapped" value={summary.dependency_count} note="Explicit references only" icon="⌁" />
            <Metric label="Risk findings" value={summary.finding_count} note="Require human validation" icon="◈" />
            <Metric label="High + critical" value={(summary.severity_counts.critical || 0) + (summary.severity_counts.high || 0)} note="Prioritize review" icon="!" accent />
          </section>

          <section className="content-grid">
            <div className="panel severity-panel">
              <div className="panel-heading"><div><div className="eyebrow">RISK DISTRIBUTION</div><h2>Findings by severity</h2></div><span className="count-pill">{totalSeverity} total</span></div>
              <div className="severity-list">
                {severityOrder.map(level => {
                  const count = summary.severity_counts[level] || 0;
                  const width = totalSeverity ? Math.max(count / totalSeverity * 100, count ? 3 : 0) : 0;
                  return <div className="severity-row" key={level}><span className={`severity-name ${level}`}>{level}</span><div className="bar-track"><div className={`bar-fill ${level}`} style={{ width: `${width}%` }} /></div><b>{count}</b></div>;
                })}
              </div>
              <p className="panel-footnote">Severity reflects configured deterministic rules, not a complete security assessment.</p>
            </div>

            <div className="panel">
              <div className="panel-heading"><div><div className="eyebrow">INVENTORY BREAKDOWN</div><h2>Asset types</h2></div></div>
              <Breakdown values={summary.asset_type_counts} empty="No asset type data returned." />
              <div className="subheading">Cloud providers</div>
              <Breakdown values={summary.provider_counts} empty="No provider data returned." />
            </div>
          </section>

          <section className="panel findings-panel">
            <div className="panel-heading"><div><div className="eyebrow">EVIDENCE-LED REVIEW</div><h2>Findings</h2></div><span className="count-pill">{data.findings.length} records</span></div>
            {data.findings.length === 0 ? <p className="muted-copy">No findings were returned for this scan. This does not prove the environment is secure.</p> :
              <div className="finding-list">{data.findings.map((finding, index) => <article className="finding" key={finding.id || index}>
                <div className="finding-top"><span className={`severity-tag ${finding.severity.toLowerCase()}`}>{finding.severity}</span><h3>{finding.title}</h3></div>
                {finding.description && <p>{finding.description}</p>}
                {finding.recommendation && <p className="recommendation"><b>Suggested review:</b> {finding.recommendation}</p>}
                {finding.evidence !== undefined && <details><summary>View evidence</summary><pre>{JSON.stringify(finding.evidence, null, 2)}</pre></details>}
              </article>)}</div>}
          </section>

          <section className="notice-panel"><div className="notice-icon">i</div><div><h3>Interpretation limits</h3><ul>{data.limitations.map((item, index) => <li key={index}>{item}</li>)}</ul></div></section>
        </>}
        <footer> ZENTRAX DISCOVERY <span>·</span> Evidence before assurance <span>·</span> No production changes performed by this dashboard</footer>
      </section>
    </main>
  );
}

function Metric({ label, value, note, icon, accent = false }: { label: string; value: number; note: string; icon: string; accent?: boolean }) {
  return <article className={`metric-card ${accent ? "metric-accent" : ""}`}><div className="metric-top"><span>{label}</span><i>{icon}</i></div><strong>{value.toLocaleString()}</strong><small>{note}</small></article>;
}

function Breakdown({ values, empty }: { values: Record<string, number>; empty: string }) {
  const entries = Object.entries(values || {}).sort((a, b) => b[1] - a[1]);
  if (!entries.length) return <p className="muted-copy">{empty}</p>;
  const max = Math.max(...entries.map(([, count]) => count), 1);
  return <div className="breakdown">{entries.map(([name, count]) => <div className="breakdown-row" key={name}><span>{name.replaceAll("_", " ")}</span><div className="mini-track"><i style={{ width: `${count / max * 100}%` }} /></div><b>{count}</b></div>)}</div>;
}

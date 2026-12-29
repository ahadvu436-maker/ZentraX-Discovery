import { useCallback, useEffect, useMemo, useState } from "react";
import type { FormEvent, ReactNode } from "react";
import {
  Activity, AlertTriangle, ArrowDownToLine, ArrowRight, Boxes, CheckCircle2,
  ChevronDown, CircleHelp, Cloud, Database, FileBarChart2, GitBranch,
  KeyRound, Layers3, LockKeyhole, Menu, RefreshCw, Search, Server,
  Shield, ShieldCheck, SlidersHorizontal, Sparkles, X
} from "lucide-react";
import { Asset, downloadReport, Finding, request, Scan } from "./api";
import CloudGrantPanel from "./CloudGrantPanel";

type Section = "overview" | "assistant" | "infrastructure" | "exposure" | "history" | "risk" | "dependencies" | "recovery" | "reports" | "audit";
type Notice = { kind: "success" | "error" | "info"; message: string };
type AnalysisKind = "risks" | "dependencies" | "backup";
type AnalysisResult = { kind: AnalysisKind; data: Record<string, unknown> };
type ResponseApproval = {
  approval_id: string;
  incident_id: string;
  requested_by: string;
  status: "pending" | "approved" | "rejected" | "expired";
  expires_at: string;
  preview: {
    steps: Array<{
      label: string;
      target_id: string;
      reason: string;
      preconditions: string[];
      blast_radius: string;
      rollback_plan: string;
      post_action_verification: string;
      requires_human_approval: boolean;
    }>;
  };
};

type IncidentCase = {
  case_id: string;
  scope_id: string;
  severity: string;
  status: "open" | "investigating" | "resolved" | "false_positive";
  signal_count: number;
  first_seen_at: string;
  last_seen_at: string;
  report: { evidence_refs?: string[]; signal_ids?: string[] };
};

type ASIScanAnalysis = {
  status: string;
  analysis_completeness: "complete" | "partial";
  specialist_errors: Array<{ agent: string; code: string }>;
  attack_path_analysis: {
    status: string;
    paths: Array<{
      entry_node: string;
      critical_asset: string;
      node_path: string[];
      hop_count: number;
      evidence_refs: string[];
      explanation: string;
      confidence: string;
      status: string;
    }>;
    limitations: string[];
  };
  scan_id: string;
  scan_status: string;
  question: string;
  historical_comparison: { baseline_scan_id: string | null; events: Array<{ id: string; timestamp: string; severity: string; event_type: string; summary: string; finding_code?: string; asset_reference?: string }>; limitations: string[] };
  assistant_answer: string | null;
  assistant_provider: string | null;
  results: Array<{
    agent: string;
    summary: string;
    findings: Array<{ code: string; severity: string; title: string; description: string; recommendation: string; evidence_refs: string[]; confidence: string }>;
    metrics: Record<string, number>;
  }>;
  limitations: string[];
};

const navigation: { id: Section; label: string; icon: typeof Activity; group: string }[] = [
  { id: "overview", label: "Overview", icon: Activity, group: "WORKSPACE" },
  { id: "assistant", label: "Intelligence Assistant", icon: Sparkles, group: "ANALYSIS" },
  { id: "infrastructure", label: "Infrastructure", icon: Server, group: "DISCOVERY" },
  { id: "exposure", label: "Exposure intelligence", icon: Cloud, group: "DISCOVERY" },
  { id: "history", label: "Historical exposure", icon: Layers3, group: "DISCOVERY" },
  { id: "risk", label: "Risk assessment", icon: Shield, group: "ANALYSIS" },
  { id: "dependencies", label: "Dependency map", icon: GitBranch, group: "ANALYSIS" },
  { id: "recovery", label: "Backup & recovery", icon: Database, group: "ANALYSIS" },
  { id: "reports", label: "Reports", icon: FileBarChart2, group: "GOVERNANCE" },
  { id: "audit", label: "Audit log", icon: LockKeyhole, group: "GOVERNANCE" }
];

const sectionCopy: Record<Section, { title: string; description: string }> = {
  overview: { title: "Security overview", description: "A consolidated view of the selected discovery assessment." },
  assistant: { title: "ZentraX Intelligence Assistant", description: "Evidence-led analysis across the selected cloud discovery scan." },
  infrastructure: { title: "Infrastructure discovery", description: "Review assets returned by the connected discovery API." },
  exposure: { title: "Exposure intelligence", description: "Internet exposure observations are not yet connected to this workspace." },
  history: { title: "Historical exposure", description: "Historical exposure evidence is not yet connected to this workspace." },
  risk: { title: "Risk assessment", description: "Evidence-based risk analysis for the selected assessment." },
  dependencies: { title: "Dependency mapping", description: "Understand service relationships and potential blast radius." },
  recovery: { title: "Backup & recovery", description: "Review backup configuration evidence. No restore action is performed." },
  reports: { title: "Assessment reports", description: "Export evidence from the selected assessment." },
  audit: { title: "Audit trail", description: "Tenant-scoped events returned by the audit API." }
};

function formatDate(value?: string) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

function severityClass(value: string) {
  const normalized = value.toLowerCase();
  return normalized === "critical" || normalized === "high" ? "severity-high" :
    normalized === "medium" ? "severity-medium" : "severity-low";
}

function ssoLoginUrl(apiBase: string, currentOrigin: string): string | null {
  let url: URL;
  try {
    url = new URL(apiBase.trim() || currentOrigin, currentOrigin);
  } catch {
    return null;
  }
  const localHttpHosts = new Set(["localhost", "127.0.0.1", "[::1]"]);
  if (
    (url.protocol !== "https:" &&
      !(url.protocol === "http:" && localHttpHosts.has(url.hostname))) ||
    url.username ||
    url.password ||
    url.search ||
    url.hash
  ) {
    return null;
  }
  url.pathname = `${url.pathname.replace(/\/+$/, "")}/auth/oidc/login`;
  return url.toString();
}

export default function App() {
  const [section, setSection] = useState<Section>("overview");
  const [apiKey, setApiKey] = useState("");
  const [apiBase, setApiBase] = useState(import.meta.env.VITE_API_BASE_URL ?? "");
  const [connected, setConnected] = useState(false);
  const [connecting, setConnecting] = useState(false);
  const [scans, setScans] = useState<Scan[]>([]);
  const [scanId, setScanId] = useState("");
  const [assets, setAssets] = useState<Asset[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [analysis, setAnalysis] = useState<AnalysisResult | null>(null);
  const [notice, setNotice] = useState<Notice | null>(null);
  const [scope, setScope] = useState("us-east-1");
  const [grantId, setGrantId] = useState("");
  const [cloudProvider, setCloudProvider] = useState<"aws" | "azure" | "gcp">("aws");
  const [accountId, setAccountId] = useState("");
  const [creating, setCreating] = useState(false);
  const [query, setQuery] = useState("");
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [loading, setLoading] = useState(false);
  const [assistantQuestion, setAssistantQuestion] = useState("Analyze this scan. Identify the most important risks, affected assets, dependency impact, backup gaps, and recommended next steps.");
  const [assistantExternalSummary, setAssistantExternalSummary] = useState(false);
  const [assistantModelTier, setAssistantModelTier] = useState<"fast" | "standard" | "deep">("standard");
  const [chatQuestion, setChatQuestion] = useState("Explain the highest-priority risk, its affected assets, and the safest next validation steps.");
  const [chatAnswer, setChatAnswer] = useState("");
  const [chatLoading, setChatLoading] = useState(false);
  const [assistantLoading, setAssistantLoading] = useState(false);
  const [assistantResult, setAssistantResult] = useState<ASIScanAnalysis | null>(null);
  const [incidentCases, setIncidentCases] = useState<IncidentCase[]>([]);
  const [incidentLoading, setIncidentLoading] = useState(false);
  const [approvalRequests, setApprovalRequests] = useState<ResponseApproval[]>([]);
  const [approvalLoading, setApprovalLoading] = useState(false);
  const [approvalIncidentId, setApprovalIncidentId] = useState("");
  const [approvalAction, setApprovalAction] = useState<"isolate_compute" | "revoke_session" | "rotate_credential" | "failover_service" | "restore_backup">("isolate_compute");
  const [approvalTargetId, setApprovalTargetId] = useState("");
  const [approvalReason, setApprovalReason] = useState("");
  const [approvalEvidenceRefs, setApprovalEvidenceRefs] = useState("");

  const activeScan = scans.find((scan) => scan.scan_id === scanId);
  const page = sectionCopy[section];
  const filteredAssets = useMemo(() => assets.filter((asset) =>
    [asset.name, asset.type, asset.provider, asset.region ?? ""].join(" ").toLowerCase().includes(query.toLowerCase())
  ), [assets, query]);

  const loadScans = useCallback(async (key: string, base: string) => {
    const result = await request<{ scans: Scan[] }>("/api/v1/cloud-discovery/scans", key, {}, base);
    const rows = result.scans ?? [];
    setScans(rows);
    if (rows.length) setScanId((current) => rows.some((item) => item.scan_id === current) ? current : rows[0].scan_id);
    else { setScanId(""); setAssets([]); setFindings([]); setAnalysis(null); }
  }, []);

  const loadSelectedScan = useCallback(async (id: string, key = apiKey, base = apiBase) => {
    if (!id) return;
    setLoading(true);
    try {
      const scan = await request<{
        assets: Array<{ id: string; name: string; asset_type: string; provider: string; region: string | null; evidence: Record<string, unknown> }>;
        findings: Array<{ id: string; severity: string; code: string; message: string; evidence: Record<string, unknown> }>;
      }>(`/api/v1/cloud-discovery/scans/${encodeURIComponent(id)}`, key, {}, base);
      setAssets(scan.assets.map((asset) => ({
        id: asset.id, name: asset.name, type: asset.asset_type,
        provider: asset.provider, region: asset.region,
        criticality: "unknown", metadata: asset.evidence ?? {}
      })));
      setFindings(scan.findings.map((finding) => ({
        id: finding.id, severity: finding.severity, title: finding.code,
        description: finding.message, evidence: finding.evidence ?? {},
        recommendation: ""
      })));
      setNotice(null);
    } catch (error) {
      setNotice({ kind: "error", message: error instanceof Error ? error.message : "Unable to load assessment." });
    } finally { setLoading(false); }
  }, [apiKey, apiBase]);

  useEffect(() => {
    if (connected && scanId) { setAnalysis(null); setAssistantResult(null); setChatAnswer(""); void loadSelectedScan(scanId); }
  }, [connected, scanId, loadSelectedScan]);

  async function connectApi(event: FormEvent) {
    event.preventDefault();
    setConnecting(true);
    try {
      const base = apiBase.replace(/\/$/, "");
      const health = await fetch(`${base}/health`, { credentials: "include" });
      if (!health.ok) throw new Error(`API health check failed (${health.status}).`);
      if (!apiKey.trim()) {
        const session = await fetch(`${base}/auth/oidc/session`, { credentials: "include" });
        if (!session.ok) throw new Error("No active SSO session. Sign in with SSO or enter a tenant API key.");
      }
      await loadScans(apiKey.trim(), apiBase);
      setIncidentCases([]);
      setApprovalRequests([]);
      setConnected(true);
      setNotice({ kind: "success", message: "Connected. Data is restricted to the authenticated tenant and assigned role." });
    } catch (error) {
      setConnected(false);
      setNotice({ kind: "error", message: error instanceof Error ? error.message : "Connection failed." });
    } finally { setConnecting(false); }
  }

  function startSso() {
    const loginUrl = ssoLoginUrl(apiBase, window.location.origin);
    if (!loginUrl) {
      setNotice({
        kind: "error",
        message: "Enter a valid HTTPS API base URL. HTTP is allowed for localhost development.",
      });
      return;
    }
    window.location.assign(loginUrl);
  }

  async function refresh() {
    if (!connected) return;
    setLoading(true);
    try {
      await loadScans(apiKey, apiBase);
      if (scanId) await loadSelectedScan(scanId, apiKey, apiBase);
    } catch (error) { setNotice({ kind: "error", message: error instanceof Error ? error.message : "Refresh failed." }); }
    finally { setLoading(false); }
  }

  async function createCloudScan(event: React.FormEvent) {
    event.preventDefault();
    setCreating(true);
    try {
      const values = scope.split(",").map((item) => item.trim()).filter(Boolean);
      const result = await request<{ scan_id: string; job_id: string; status: string; notice: string }>(
        "/api/v1/cloud-discovery", apiKey, {
          method: "POST",
          body: JSON.stringify({
            grant_id: grantId.trim(),
            provider: cloudProvider,
            account_id: cloudProvider === "aws" ? accountId.trim() : null,
            regions: cloudProvider === "aws" ? values : [],
            subscription_ids: cloudProvider === "azure" ? values : [],
            project_ids: cloudProvider === "gcp" ? values : []
          })
        }, apiBase
      );
      await loadScans(apiKey, apiBase);
      setScanId(result.scan_id);
      setNotice({ kind: "success", message: `Cloud discovery queued (${result.job_id}). Refresh to follow job and scan status.` });
    } catch (error) {
      setNotice({ kind: "error", message: error instanceof Error ? error.message : "Could not queue cloud discovery." });
    } finally { setCreating(false); }
  }

  async function loadAnalysis(kind: "risks" | "dependencies" | "backup") {
    if (!scanId) return;
    setLoading(true);
    try {
      const result = await request<Record<string, unknown>>(
        `/api/v1/cloud-discovery/scans/${encodeURIComponent(scanId)}/analysis/${kind}`, apiKey, {}, apiBase
      );
      setAnalysis({ kind, data: result });
      setNotice(null);
    } catch (error) {
      setNotice({ kind: "error", message: error instanceof Error ? error.message : "Analysis request failed." });
    } finally { setLoading(false); }
  }

  async function runAssistant(event: FormEvent) {
    event.preventDefault();
    if (!scanId) return;
    setAssistantLoading(true);
    try {
      const result = await request<ASIScanAnalysis>(
        `/api/v1/asi/scans/${encodeURIComponent(scanId)}/analysis`,
        apiKey,
        {
          method: "POST",
          body: JSON.stringify({
            question: assistantQuestion,
            include_ai_summary: assistantExternalSummary,
            model_tier: assistantModelTier
          })
        },
        apiBase
      );
      setAssistantResult(result);
      setNotice({ kind: "success", message: "ZX-ASI completed evidence-based analysis of the selected persisted scan." });
    } catch (error) {
      setNotice({ kind: "error", message: error instanceof Error ? error.message : "Assistant analysis failed." });
    } finally { setAssistantLoading(false); }
  }

  async function askAssistant(event: FormEvent) {
    event.preventDefault();
    if (!chatQuestion.trim()) return;
    setChatLoading(true);
    try {
      const result = await request<{ answer: string; provider: string }>(
        "/api/v1/asi/chat",
        apiKey,
        {
          method: "POST",
          body: JSON.stringify({
            prompt: chatQuestion,
            scan_id: scanId || null,
            model_tier: assistantModelTier
          })
        },
        apiBase
      );
      setChatAnswer(result.answer);
      setNotice({ kind: "success", message: "ZentraX Assistant answered using the configured ASI:One provider." });
    } catch (error) {
      setNotice({ kind: "error", message: error instanceof Error ? error.message : "Assistant chat failed." });
    } finally { setChatLoading(false); }
  }

  async function loadIncidentCases() {
    if (!connected) return;
    setIncidentLoading(true);
    try {
      const result = await request<{ cases: IncidentCase[] }>(
        "/api/v1/asi/incidents/cases?limit=100", apiKey, {}, apiBase
      );
      setIncidentCases(result.cases ?? []);
    } catch (error) {
      setNotice({ kind: "error", message: error instanceof Error ? error.message : "Incident case retrieval failed." });
    } finally { setIncidentLoading(false); }
  }

  async function correlateRecentIncidents() {
    if (!connected) return;
    setIncidentLoading(true);
    try {
      await request<{ persisted_cases: IncidentCase[] }>(
        "/api/v1/asi/incidents/correlate?lookback_hours=24&limit=100",
        apiKey,
        { method: "POST" },
        apiBase
      );
      const result = await request<{ cases: IncidentCase[] }>(
        "/api/v1/asi/incidents/cases?limit=100", apiKey, {}, apiBase
      );
      setIncidentCases(result.cases ?? []);
      setNotice({ kind: "success", message: "Recent authorized telemetry was correlated and incident cases were refreshed." });
    } catch (error) {
      setNotice({ kind: "error", message: error instanceof Error ? error.message : "Incident correlation failed." });
    } finally { setIncidentLoading(false); }
  }

  async function createResponseApproval(event: FormEvent) {
    event.preventDefault();
    if (!approvalIncidentId.trim() || !approvalTargetId.trim() || !approvalReason.trim()) return;
    setApprovalLoading(true);
    try {
      await request(
        "/api/v1/asi/response/approvals",
        apiKey,
        {
          method: "POST",
          body: JSON.stringify({
            incident_id: approvalIncidentId.trim(),
            actions: [{
              action: approvalAction,
              target_id: approvalTargetId.trim(),
              reason: approvalReason.trim()
            }],
            evidence_refs: approvalEvidenceRefs.split(",").map((item) => item.trim()).filter(Boolean),
            expires_in_seconds: 900
          })
        },
        apiBase
      );
      setApprovalTargetId("");
      setApprovalReason("");
      setApprovalEvidenceRefs("");
      await loadApprovalQueue();
      setNotice({ kind: "success", message: "Non-executable response preview submitted for independent approval." });
    } catch (error) {
      setNotice({ kind: "error", message: error instanceof Error ? error.message : "Could not submit response approval request." });
    } finally { setApprovalLoading(false); }
  }

  async function loadApprovalQueue() {
    if (!connected) return;
    setApprovalLoading(true);
    try {
      const result = await request<{ approvals: ResponseApproval[] }>(
        "/api/v1/asi/response/approvals?status=pending&limit=100", apiKey, {}, apiBase
      );
      setApprovalRequests(result.approvals ?? []);
    } catch (error) {
      setNotice({ kind: "error", message: error instanceof Error ? error.message : "Approval queue retrieval failed. An OIDC admin session is required." });
    } finally { setApprovalLoading(false); }
  }

  async function decideApproval(approvalId: string, decision: "approved" | "rejected") {
    setApprovalLoading(true);
    try {
      await request(
        `/api/v1/asi/response/approvals/${encodeURIComponent(approvalId)}/decision`,
        apiKey,
        { method: "POST", body: JSON.stringify({ decision }) },
        apiBase
      );
      await loadApprovalQueue();
      setNotice({ kind: "success", message: `Approval request ${decision}. No infrastructure action was executed.` });
    } catch (error) {
      setNotice({ kind: "error", message: error instanceof Error ? error.message : "Approval decision failed." });
    } finally { setApprovalLoading(false); }
  }

  async function exportReport(format: "csv" | "pdf") {
    try { await downloadReport(scanId, format, apiKey, apiBase); }
    catch (error) { setNotice({ kind: "error", message: error instanceof Error ? error.message : "Export failed." }); }
  }

  async function disconnect() {
    if (!apiKey) {
      try {
        await fetch(`${apiBase.replace(/\/$/, "")}/auth/oidc/logout`, {
          method: "POST", credentials: "include"
        });
      } catch { /* Local UI state is still cleared if the session service is unavailable. */ }
    }
    setConnected(false); setApiKey(""); setScans([]); setScanId("");
    setAssets([]); setFindings([]); setAnalysis(null);
    setIncidentCases([]); setApprovalRequests([]);
    setApprovalIncidentId(""); setApprovalTargetId(""); setApprovalReason(""); setApprovalEvidenceRefs("");
    setNotice({ kind: "info", message: "Disconnected. Local credentials and scan data have been cleared from this page." });
  }

  const highFindings = findings.filter((item) => ["critical", "high"].includes(item.severity.toLowerCase())).length;

  return (
    <div className="app-shell">
      <aside className={`sidebar ${sidebarOpen ? "sidebar-open" : ""}`}>
        <div className="brand-lockup">
          <div className="brand-mark">ZX</div>
          <div><strong>ZENTRAX</strong><span>DISCOVERY</span></div>
          <button className="icon-button mobile-close" onClick={() => setSidebarOpen(false)} aria-label="Close navigation"><X size={18} /></button>
        </div>
        <div className="workspace-switch"><div className="workspace-avatar">W</div><div><b>Workspace</b><small>{connected ? "Tenant API session" : "Not connected"}</small></div><ChevronDown size={15} /></div>
        <nav>
          {(["WORKSPACE", "DISCOVERY", "ANALYSIS", "GOVERNANCE"] as const).map((group) => (
            <div className="nav-group" key={group}>
              <div className="nav-label">{group}</div>
              {navigation.filter((item) => item.group === group).map((item) => {
                const Icon = item.icon;
                return <button key={item.id} className={`nav-item ${section === item.id ? "active" : ""}`} onClick={() => { setSection(item.id); setSidebarOpen(false); }}>
                  <Icon size={17} strokeWidth={1.8} /><span>{item.label}</span>
                  {item.id === "infrastructure" && connected && <span className="nav-count">{assets.length}</span>}
                </button>;
              })}
            </div>
          ))}
        </nav>
        <div className="sidebar-bottom">
          <div className="read-only-note"><ShieldCheck size={16} /><span>Read-only assessment mode</span></div>
          <button className="nav-item" onClick={() => setNotice({ kind: "info", message: "This early release has no user profile or SSO settings screen." })}><SlidersHorizontal size={17} /><span>Settings</span></button>
          <div className="sidebar-version"><span className="status-dot" /> Early access <span>v0.1</span></div>
        </div>
      </aside>

      {sidebarOpen && <button className="mobile-scrim" aria-label="Close menu" onClick={() => setSidebarOpen(false)} />}
      <main className="main-area">
        <header className="topbar">
          <div className="breadcrumb"><button className="icon-button mobile-menu" onClick={() => setSidebarOpen(true)} aria-label="Open navigation"><Menu size={19} /></button><span>Workspace</span><span className="crumb-slash">/</span><b>{page.title}</b></div>
          <div className="topbar-right">
            <div className={`connection-pill ${connected ? "connected" : ""}`}><span className="status-dot" />{connected ? "API connected" : "Not connected"}</div>
            {connected && <button className="text-button" onClick={() => void disconnect()}>Disconnect</button>}
            <div className="avatar">ZX</div>
          </div>
        </header>

        <div className="content-wrap">
          <div className="page-heading">
            <div><div className="eyebrow"><span className="eyebrow-line" /> SECURITY OPERATIONS</div><h1>{page.title}</h1><p>{page.description}</p></div>
            <div className="heading-actions">
              {connected && <button className="secondary-button" onClick={refresh} disabled={loading}><RefreshCw size={15} className={loading ? "spin" : ""} /> Refresh</button>}
              {!connected && <button className="secondary-button" onClick={() => document.getElementById("connection-panel")?.scrollIntoView({ behavior: "smooth" })}><KeyRound size={15} /> Connect API</button>}
            </div>
          </div>

          {notice && <div className={`notice notice-${notice.kind}`} role="status"><span>{notice.kind === "success" ? <CheckCircle2 size={17} /> : notice.kind === "error" ? <AlertTriangle size={17} /> : <CircleHelp size={17} />}</span><p>{notice.message}</p><button className="icon-button" onClick={() => setNotice(null)} aria-label="Dismiss notification"><X size={16} /></button></div>}

          {!connected && <section className="connection-panel" id="connection-panel">
            <div className="connection-icon"><KeyRound size={21} /></div>
            <div className="connection-copy"><h2>Connect to your ZentraX API</h2><p>Use a tenant API key or sign in through the configured OIDC identity provider. Browser SSO requires the API to be available on the same origin through your TLS reverse proxy.</p></div>
            <form className="connect-form" onSubmit={connectApi}>
              <label>API base URL <input value={apiBase} onChange={(e) => setApiBase(e.target.value)} placeholder="Leave blank for same-origin / local proxy" /></label>
              <label>Tenant API key (optional when using SSO) <input type="password" autoComplete="off" value={apiKey} onChange={(e) => setApiKey(e.target.value)} placeholder="Paste your API key" /></label>
              <button className="primary-button" type="submit" disabled={connecting}>{connecting ? "Connecting…" : "Connect securely"} <ArrowRight size={16} /></button>
              <button className="secondary-button" type="button" onClick={startSso}>Sign in with enterprise SSO</button>
            </form>
            <div className="connection-foot"><LockKeyhole size={13} /> Never paste cloud provider credentials here. Use approved server-side secret management.</div>
          </section>}

          {connected && <div className="environment-banner"><div><span className="demo-tag">CLOUD DISCOVERY</span><b>Tenant-authenticated cloud workspace</b><span>Scans use pre-approved provider grants and server-side credentials. No provider credentials are entered in this browser.</span></div><span className="environment-detail"><ShieldCheck size={15} /> Tenant-authenticated</span></div>}

          {section === "overview" && <>
            <div className="metric-grid">
              <Metric icon={Boxes} label="Assets in assessment" value={connected ? String(assets.length) : "—"} detail={connected ? "Selected scan" : "Connect API to load"} />
              <Metric icon={AlertTriangle} label="High / critical findings" value={connected ? String(highFindings) : "—"} detail="Requires human validation" tone="amber" />
              <Metric icon={GitBranch} label="Dependencies mapped" value={connected && activeScan ? "Available" : "—"} detail="Open dependency analysis" />
              <Metric icon={ShieldCheck} label="API access" value={connected ? "Authenticated" : "Offline"} detail="Tenant API key session" tone="green" />
            </div>
            <div className="section-grid">
              <section className="panel panel-main"><PanelHeader title="Assessment inventory" subtitle="Recent tenant scans" action={<button className="inline-action" onClick={() => setSection("infrastructure")}>View inventory <ArrowRight size={14} /></button>} />
                {!connected ? <EmptyState title="Connect your API to begin" text="Assessment data will appear here after a successful tenant API connection." /> :
                  scans.length === 0 ? <EmptyState title="No cloud scans yet" text="Create an authorized AWS, Azure or GCP scan after a grant has been provisioned." /> :
                    <div className="scan-list">{scans.slice(0, 5).map((scan) => <button className={`scan-row ${scan.scan_id === scanId ? "selected" : ""}`} key={scan.scan_id} onClick={() => setScanId(scan.scan_id)}><div className="scan-icon"><Database size={17} /></div><div className="scan-info"><b>{typeof scan.scope === "string" ? scan.scope : JSON.stringify(scan.scope)}</b><small>{formatDate(scan.created_at)}</small></div><span className="scan-status"><span className="status-dot" />{scan.status}</span><ArrowRight size={15} /></button>)}</div>}
              </section>
              <section className="panel"><PanelHeader title="Risk signal" subtitle="Finding severity distribution" />
                {!connected || findings.length === 0 ? <EmptyState title="No findings loaded" text="Select an assessment with findings to view its severity profile." /> :
                  <div className="severity-summary">{["critical", "high", "medium", "low"].map((level) => <div className="severity-line" key={level}><span className={`severity-label ${severityClass(level)}`}>{level}</span><b>{findings.filter((item) => item.severity.toLowerCase() === level).length}</b><div className="severity-track"><i style={{ width: `${findings.length ? findings.filter((item) => item.severity.toLowerCase() === level).length / findings.length * 100 : 0}%` }} /></div></div>)}</div>}
              </section>
            </div>
            <section className="panel"><PanelHeader title="Recent findings" subtitle="Evidence returned by the selected assessment" action={<button className="inline-action" onClick={() => setSection("risk")}>Review findings <ArrowRight size={14} /></button>} />
              <FindingTable findings={findings.slice(0, 4)} />
            </section>
          </>}

          {section === "infrastructure" && <section className="panel"><PanelHeader title="Discovered assets" subtitle={activeScan ? `Assessment ${activeScan.scan_id.slice(0, 8)} · ${assets.length} assets` : "Select or create an assessment"} action={<div className="table-actions"><div className="search-box"><Search size={15} /><input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Search assets" /></div></div>} />
            {!connected ? <EmptyState title="API connection required" text="Connect a tenant API key to retrieve infrastructure records." /> : <>
              <div className="table-wrap"><table><thead><tr><th>ASSET</th><th>TYPE</th><th>PROVIDER</th><th>REGION</th><th>CRITICALITY</th></tr></thead><tbody>
                {filteredAssets.map((asset) => <tr key={asset.id}><td><div className="asset-name"><span className="asset-icon"><Server size={15} /></span><span><b>{asset.name}</b><small>{asset.id.slice(0, 15)}</small></span></div></td><td>{asset.type}</td><td><span className="provider-label">{asset.provider}</span></td><td>{asset.region ?? "—"}</td><td><span className={`severity-label ${severityClass(asset.criticality)}`}>{asset.criticality}</span></td></tr>)}
              </tbody></table>{filteredAssets.length === 0 && <EmptyState title="No matching assets" text="Try a different search or select another assessment." />}</div>
              <p className="table-footnote">Inventory source: current backend API. Confirm provider and collection coverage before relying on completeness.</p>
            </>}</section>}

          {section === "assistant" && <section className="panel assistant-panel">
            <PanelHeader title="Ask ZentraX Intelligence" subtitle="Chat with ASI:One using the selected scan and tenant knowledge when enabled." />
            {!connected ? <EmptyState title="Connect the Discovery API" text="Connect with your tenant API key or OIDC session before using the Assistant." /> : <>
              <div className="assistant-scan-context"><span><Database size={15} /> {scanId ? "Selected scan " + scanId.slice(0, 12) : "No scan selected"}</span><span>Tenant-scoped · Evidence-aware · Read-only</span></div>
              <form className="assistant-form" onSubmit={askAssistant}>
                <label htmlFor="assistant-chat-question">Ask a question</label>
                <textarea id="assistant-chat-question" value={chatQuestion} onChange={(event) => setChatQuestion(event.target.value)} maxLength={12000} rows={3} />
                <button className="primary-button" type="submit" disabled={chatLoading || !chatQuestion.trim()}>{chatLoading ? "Thinking…" : "Ask ZentraX Assistant"} <Sparkles size={15} /></button>
              </form>
              {chatAnswer && <div className="assistant-model-answer"><b>Assistant response</b><p>{chatAnswer}</p><small>Generated by the configured external ASI:One provider. Verify consequential claims against the evidence.</small></div>}
            </>}
          </section>}
          {section === "assistant" && <section className="panel assistant-panel">
            <PanelHeader title="Discovery Intelligence" subtitle="Six bounded specialists analyze the selected persisted scan." />
            {!connected || !scanId ? <EmptyState title="Select a completed scan" text="Connect the API and select a completed tenant scan before running the Intelligence Assistant." /> : <>
              <div className="assistant-scan-context"><span><Database size={15} /> Scan {scanId.slice(0, 12)}</span><span>Read-only · Tenant-scoped · Evidence-backed</span></div>
              <form className="assistant-form" onSubmit={runAssistant}>
                <label htmlFor="assistant-question">What should the Assistant investigate?</label>
                <textarea id="assistant-question" value={assistantQuestion} onChange={(event) => setAssistantQuestion(event.target.value)} maxLength={4000} rows={4} />
                <label className="assistant-model-label" htmlFor="assistant-model-tier">Analysis model</label>
                <select id="assistant-model-tier" value={assistantModelTier} onChange={(event) => setAssistantModelTier(event.target.value as "fast" | "standard" | "deep")}>
                  <option value="fast">Fast · ASI:One Mini</option>
                  <option value="standard">Standard · ASI:One</option>
                  <option value="deep">Deep · ASI:One Ultra</option>
                </select>
                <label className="assistant-opt-in"><input type="checkbox" checked={assistantExternalSummary} onChange={(event) => setAssistantExternalSummary(event.target.checked)} /> Allow a bounded specialist summary to be sent to the external ASI:One model (requires deployment opt-in).</label>
                <button className="primary-button" type="submit" disabled={assistantLoading || !assistantQuestion.trim()}>{assistantLoading ? "Analyzing scan…" : "Analyze selected scan"} <Sparkles size={15} /></button>
              </form>
              {assistantResult && <div className="assistant-results">
                <div className="assistant-history">
                  <div className="assistant-history-heading">
                    <b>Analysis validation</b>
                    <small>{assistantResult.analysis_completeness === "complete" ? "All registered specialists returned validated results" : "Partial analysis — specialist failure detected"}</small>
                  </div>
                  {assistantResult.specialist_errors.length > 0 && assistantResult.specialist_errors.map((item, index) =>
                    <div className="assistant-history-event" key={item.agent + index}>
                      <span className="severity-label severity-medium">PARTIAL</span>
                      <div><b>{item.agent}</b><p>{item.code}</p><small>This specialist result was excluded; other validated results are retained.</small></div>
                    </div>
                  )}
                </div>
                <div className="assistant-history">
                  <div className="assistant-history-heading">
                    <b>Attack-path simulation</b>
                    <small>{assistantResult.attack_path_analysis.paths.length} candidate path(s) · {assistantResult.attack_path_analysis.status}</small>
                  </div>
                  {assistantResult.attack_path_analysis.paths.length > 0 ? assistantResult.attack_path_analysis.paths.map((path, index) =>
                    <div className="assistant-history-event" key={path.entry_node + path.critical_asset + index}>
                      <span className="severity-label severity-high">SIMULATED</span>
                      <div>
                        <b>{path.entry_node} → {path.critical_asset}</b>
                        <p>{path.node_path.join(" → ")}</p>
                        <small>{path.hop_count} hop(s) · {path.confidence} · {path.status}</small>
                        {path.evidence_refs.length > 0 && <small>Evidence: {path.evidence_refs.join(", ")}</small>}
                      </div>
                    </div>
                  ) : <p className="assistant-no-findings">No path was found in the supplied authorized dependency graph. This does not prove that no attack path exists.</p>}
                  {assistantResult.attack_path_analysis.limitations.map((item, index) => <small className="assistant-history-limit" key={index}>{item}</small>)}
                </div>
                {assistantResult.assistant_answer && <div className="assistant-model-answer"><b>ASI:One synthesis</b><p>{assistantResult.assistant_answer}</p><small>External model output · Verify important claims against the evidence below.</small></div>}
                <div className="assistant-specialists">{assistantResult.results.map((item) => <details className="assistant-specialist" key={item.agent} open>
                  <summary><span>{item.agent}</span><small>{item.findings.length} findings</small></summary>
                  <p>{item.summary}</p>
                  {item.findings.length > 0 ? <div className="assistant-finding-list">{item.findings.map((finding, index) => <div className="assistant-finding" key={finding.code + index}><span className={`severity-label ${severityClass(finding.severity)}`}>{finding.severity}</span><div><b>{finding.title}</b><p>{finding.description}</p><small>{finding.recommendation}</small>{finding.evidence_refs.length > 0 && <small>Evidence: {finding.evidence_refs.join(", ")}</small>}</div></div>)}</div> : <p className="assistant-no-findings">No findings produced by this specialist from the available evidence.</p>}
                </details>)}</div>
                <div className="assistant-history">
                  <div className="assistant-history-heading"><b>Historical exposure intelligence</b><small>{assistantResult.historical_comparison.baseline_scan_id ? "Baseline: " + assistantResult.historical_comparison.baseline_scan_id.slice(0, 12) : "No successful baseline scan yet"}</small></div>
                  {assistantResult.historical_comparison.events.length > 0 ? assistantResult.historical_comparison.events.map((event) => <div className="assistant-history-event" key={event.id}><span className={`severity-label ${severityClass(event.severity)}`}>{event.severity}</span><div><b>{event.event_type.replaceAll("_", " ")}</b><p>{event.summary}</p><small>{event.timestamp} · {event.asset_reference || event.finding_code || "scan evidence"}</small></div></div>) : <p className="assistant-no-findings">No evidence-backed changes were found against the selected successful baseline, or no baseline exists.</p>}
                  {assistantResult.historical_comparison.limitations.map((item, index) => <small className="assistant-history-limit" key={index}>{item}</small>)}
                </div>
                <div className="assistant-limitations"><b>Analysis limitations</b><ul>{assistantResult.limitations.map((item, index) => <li key={index}>{item}</li>)}</ul></div>
              </div>}
            </>}
          </section>}
          {section === "assistant" && <section className="panel assistant-panel">
            <PanelHeader
              title="Incident intelligence"
              subtitle="Correlate persisted, tenant-authorized telemetry into investigation hypotheses. No response action is executed."
              action={<div className="heading-actions">
                <button className="secondary-button" onClick={() => void loadIncidentCases()} disabled={!connected || incidentLoading}>Refresh cases</button>
                <button className="primary-button" onClick={() => void correlateRecentIncidents()} disabled={!connected || incidentLoading}>{incidentLoading ? "Correlating…" : "Correlate last 24 hours"}</button>
              </div>}
            />
            {!connected ? <EmptyState title="Connect the Discovery API" text="Connect with your tenant session to view incident cases." /> :
              incidentCases.length ? <div className="assistant-history">
                {incidentCases.map((item) => <div className="assistant-history-event" key={item.case_id}>
                  <span className={`severity-label ${severityClass(item.severity)}`}>{item.severity}</span>
                  <div>
                    <b>{item.status.replaceAll("_", " ")} · {item.scope_id}</b>
                    <p>{item.signal_count} correlated signal(s)</p>
                    <small>{formatDate(item.first_seen_at)} – {formatDate(item.last_seen_at)}</small>
                    {item.report.evidence_refs?.length ? <small>Evidence: {item.report.evidence_refs.join(", ")}</small> : null}
                  </div>
                </div>)}
              </div> : <EmptyState title="No incident cases loaded" text="Refresh cases or correlate recent telemetry to review evidence-backed investigation hypotheses." />}
            <p className="table-footnote">Correlations are hypotheses, not proof of compromise or causality. Production containment and recovery remain approval-gated and disabled in this release.</p>
          </section>}
          {section === "assistant" && <section className="panel assistant-panel">
            <PanelHeader
              title="Response approval queue"
              subtitle="Independent OIDC-admin review of exact-target response previews. Approval does not execute the proposed action."
              action={<button className="secondary-button" onClick={() => void loadApprovalQueue()} disabled={!connected || !!apiKey.trim() || approvalLoading}>{approvalLoading ? "Loading…" : "Load pending approvals"}</button>}
            />
            {!connected ? <EmptyState title="Connect the Discovery API" text="Connect with enterprise SSO to review response approvals." /> : <>
              <form className="assistant-form" onSubmit={createResponseApproval}>
                <label htmlFor="approval-incident-id">Incident / case reference</label>
                <input id="approval-incident-id" value={approvalIncidentId} onChange={(event) => setApprovalIncidentId(event.target.value)} maxLength={128} required placeholder="Paste an incident or case ID" />
                <label htmlFor="approval-action">Proposed defensive action</label>
                <select id="approval-action" value={approvalAction} onChange={(event) => setApprovalAction(event.target.value as typeof approvalAction)}>
                  <option value="isolate_compute">Isolate compute resource</option>
                  <option value="revoke_session">Revoke identity session</option>
                  <option value="rotate_credential">Rotate exposed credential</option>
                  <option value="failover_service">Fail over service</option>
                  <option value="restore_backup">Restore from verified backup</option>
                </select>
                <label htmlFor="approval-target">Exact target ID</label>
                <input id="approval-target" value={approvalTargetId} onChange={(event) => setApprovalTargetId(event.target.value)} maxLength={200} required placeholder="Exact resource / session reference" />
                <label htmlFor="approval-reason">Evidence-based reason</label>
                <textarea id="approval-reason" value={approvalReason} onChange={(event) => setApprovalReason(event.target.value)} maxLength={500} required rows={2} placeholder="Explain why this defensive action is proposed" />
                <label htmlFor="approval-evidence-refs">Evidence references (comma-separated)</label>
                <input id="approval-evidence-refs" value={approvalEvidenceRefs} onChange={(event) => setApprovalEvidenceRefs(event.target.value)} maxLength={4000} required placeholder="finding-id, telemetry-ref, backup-evidence-id" />
                <button className="primary-button" type="submit" disabled={approvalLoading || !!apiKey.trim() || !approvalIncidentId.trim() || !approvalTargetId.trim() || !approvalReason.trim() || !approvalEvidenceRefs.trim()}>{approvalLoading ? "Submitting…" : "Create preview & request approval"}</button>
              </form>
              <p className="table-footnote">Requires an OIDC admin session with no tenant API key selected. This creates a preview and approval record only; it does not run the action.</p>
              {approvalRequests.length ? <div className="assistant-history">
                {approvalRequests.map((item) => <div className="assistant-history-event" key={item.approval_id}>
                  <span className="severity-label severity-medium">PENDING</span>
                  <div>
                    <b>{item.incident_id}</b>
                    <p>Requested by {item.requested_by} · Expires {formatDate(item.expires_at)}</p>
                    {item.preview.steps.map((step, index) => <div className="approval-step-details" key={index}>
                      <b>{step.label}: {step.target_id}</b>
                      <small>{step.reason}</small>
                      <small>Blast radius: {step.blast_radius}</small>
                      <small>Preconditions: {step.preconditions.join("; ")}</small>
                      <small>Rollback: {step.rollback_plan}</small>
                      <small>Verify: {step.post_action_verification}</small>
                    </div>)}
                    <div className="heading-actions">
                      <button className="secondary-button" onClick={() => void decideApproval(item.approval_id, "rejected")} disabled={approvalLoading || !!apiKey.trim()}>Reject</button>
                      <button className="primary-button" onClick={() => void decideApproval(item.approval_id, "approved")} disabled={approvalLoading || !!apiKey.trim()}>Approve</button>
                    </div>
                  </div>
                </div>)}
              </div> : <EmptyState title="No pending approvals loaded" text="Load the queue to review tenant-scoped response approval requests. This requires an OIDC admin session." />}
            </>}
            <p className="table-footnote">The requester cannot approve their own request. Every decision is audited. Approval records are not execution tokens; production actions remain disabled.</p>
          </section>}
          {section === "risk" && <AnalysisPanel kind="risks" connected={connected} scanId={scanId} loading={loading} analysis={analysis} title="Risk assessment" description="Deterministic assessment based on the evidence currently available." onRun={() => void loadAnalysis("risks")} findings={findings} />}
          {section === "dependencies" && <AnalysisPanel kind="dependencies" connected={connected} scanId={scanId} loading={loading} analysis={analysis} title="Dependency analysis" description="Relationships and graph checks derived from the selected scan." onRun={() => void loadAnalysis("dependencies")} />}
          {section === "recovery" && <AnalysisPanel kind="backup" connected={connected} scanId={scanId} loading={loading} analysis={analysis} title="Backup & recovery evidence" description="Configuration evidence only. No restore test is initiated by this console." onRun={() => void loadAnalysis("backup")} />}
          {section === "reports" && <section className="panel report-panel"><PanelHeader title="Export assessment evidence" subtitle="Exports are generated by the backend for the selected scan." />
            {!connected || !scanId ? <EmptyState title="Select an assessment" text="Connect to the API and select a scan before exporting." /> : <div className="export-grid"><ExportCard icon={FileBarChart2} title="CSV evidence export" text="Download asset and finding records as CSV." onClick={() => void exportReport("csv")} /><ExportCard icon={FileBarChart2} title="PDF assessment report" text="Download the backend-generated assessment report." onClick={() => void exportReport("pdf")} /></div>}
            <p className="table-footnote">Reports include limitations and are not security certifications.</p></section>}
          {section === "audit" && <AuditPanel connected={connected} apiKey={apiKey} apiBase={apiBase} />}
          {(section === "exposure" || section === "history") && <section className="panel roadmap-panel"><div className="roadmap-icon"><Sparkles size={22} /></div><span className="coming-tag">NOT CONNECTED</span><h2>{page.title} is not available yet</h2><p>The current backend does not expose a live data source for this module. This screen intentionally does not invent exposure records or historical events.</p><div className="roadmap-note"><ShieldCheck size={16} /> This module will be enabled only after an authorized evidence source and its API are implemented and tested.</div></section>}

          {connected && <CloudGrantPanel apiKey={apiKey} apiBase={apiBase} selectedGrantId={grantId} onSelect={setGrantId} />}
          {connected && <section className="create-panel"><div><div className="eyebrow">AUTHORIZED CLOUD WORKFLOW</div><h3>Start infrastructure discovery</h3><p>Requires an active customer-approved grant and a server-side credential binding. The scan is read-only.</p></div><form onSubmit={createCloudScan}><label>Authorization grant ID<input value={grantId} onChange={(e) => setGrantId(e.target.value)} placeholder="Provisioned grant identifier" required minLength={1} maxLength={200} /></label><label>Cloud provider<select value={cloudProvider} onChange={(e) => setCloudProvider(e.target.value as "aws" | "azure" | "gcp")}><option value="aws">AWS</option><option value="azure">Azure</option><option value="gcp">Google Cloud</option></select></label>{cloudProvider === "aws" && <label>12-digit AWS account ID<input value={accountId} onChange={(e) => setAccountId(e.target.value)} placeholder="123456789012" inputMode="numeric" pattern="[0-9]{12}" required /></label>}<label>{cloudProvider === "aws" ? "Approved AWS regions (comma-separated)" : cloudProvider === "azure" ? "Approved Azure subscription IDs (comma-separated)" : "Approved GCP project IDs (comma-separated)"}<input value={scope} onChange={(e) => setScope(e.target.value)} placeholder={cloudProvider === "aws" ? "us-east-1,us-west-2" : cloudProvider === "azure" ? "subscription-id" : "project-id"} required /></label><button className="primary-button" disabled={creating || !grantId.trim()}>{creating ? "Queueing…" : "Queue authorized scan"} <ArrowRight size={15} /></button></form></section>}
          <footer className="page-footer"><span>© ZentraX Discovery</span><span><Shield size={13} /> Evidence-led · Read-only · Early development</span></footer>
        </div>
      </main>
    </div>
  );
}

function Metric({ icon: Icon, label, value, detail, tone = "" }: { icon: typeof Activity; label: string; value: string; detail: string; tone?: string }) {
  return <div className="metric-card"><div className="metric-top"><span>{label}</span><div className={`metric-icon ${tone}`}><Icon size={17} /></div></div><strong>{value}</strong><small>{detail}</small></div>;
}

function PanelHeader({ title, subtitle, action }: { title: string; subtitle: string; action?: ReactNode }) {
  return <div className="panel-header"><div><h2>{title}</h2><p>{subtitle}</p></div>{action}</div>;
}

function EmptyState({ title, text }: { title: string; text: string }) {
  return <div className="empty-state"><div className="empty-icon"><Database size={19} /></div><b>{title}</b><p>{text}</p></div>;
}

function FindingTable({ findings }: { findings: Finding[] }) {
  if (!findings.length) return <EmptyState title="No findings to display" text="Findings will appear after an assessment is selected." />;
  return <div className="finding-list">{findings.map((finding) => <div className="finding-row" key={finding.id}><span className={`severity-label ${severityClass(finding.severity)}`}>{finding.severity}</span><div><b>{finding.title}</b><p>{finding.description}</p></div><ArrowRight size={15} /></div>)}</div>;
}

function AnalysisPanel({ kind, connected, scanId, loading, analysis, title, description, onRun, findings }: { kind: AnalysisKind; connected: boolean; scanId: string; loading: boolean; analysis: AnalysisResult | null; title: string; description: string; onRun: () => void; findings?: Finding[] }) {
  const active = analysis?.kind === kind ? analysis.data : null;
  return <section className="panel analysis-panel"><PanelHeader title={title} subtitle={description} />
    {!connected || !scanId ? <EmptyState title="Assessment required" text="Connect the API and select an assessment to run this analysis." /> :
      <><div className="analysis-toolbar"><span className="analysis-scope"><CheckCircle2 size={15} /> Selected scan: {scanId.slice(0, 8)}</span><button className="primary-button" onClick={onRun} disabled={loading}>{loading ? "Analyzing…" : "Run analysis"} <ArrowRight size={15} /></button></div>
      {kind === "risks" && findings && <FindingTable findings={findings} />}
      {active && kind === "dependencies" && <DependencyGraph data={active} />}
      {active && kind === "risks" && <RiskAnalysisSummary data={active} />}
      {active && kind === "backup" && <BackupAnalysisSummary data={active} />}
      {!active && !findings?.length && <EmptyState title="Analysis has not been run" text="Run the backend analysis to inspect its evidence and result." />}</>}
  </section>;
}

type GraphNode = { id: string; name: string; type: string; provider: string };
type GraphEdge = { source: string; target: string; relation: string; evidence_field: string };

function recordValue(value: unknown): Record<string, unknown> {
  return value && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : {};
}

function DependencyGraph({ data }: { data: Record<string, unknown> }) {
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const nodes: GraphNode[] = (Array.isArray(data.nodes) ? data.nodes : [])
    .filter((item): item is Record<string, unknown> => !!item && typeof item === "object")
    .map((item) => ({
      id: String(item.id ?? ""),
      name: String(item.name ?? item.id ?? "Unnamed asset"),
      type: String(item.type ?? "unknown"),
      provider: String(item.provider ?? "unknown")
    })).filter((item) => item.id.length > 0);
  const visibleNodes = nodes.slice(0, 60);
  const visibleIds = new Set(visibleNodes.map((node) => node.id));
  const edges: GraphEdge[] = (Array.isArray(data.edges) ? data.edges : [])
    .filter((item): item is Record<string, unknown> => !!item && typeof item === "object")
    .map((item) => ({
      source: String(item.source ?? ""),
      target: String(item.target ?? ""),
      relation: String(item.relation ?? "depends_on"),
      evidence_field: String(item.evidence_field ?? "metadata")
    })).filter((edge) => visibleIds.has(edge.source) && visibleIds.has(edge.target)).slice(0, 180);
  const columns = 3;
  const nodeWidth = 220;
  const nodeHeight = 70;
  const gapX = 42;
  const gapY = 44;
  const width = 3 * nodeWidth + 2 * gapX + 40;
  const rows = Math.max(1, Math.ceil(visibleNodes.length / columns));
  const height = rows * (nodeHeight + gapY) + 24;
  const position = (index: number) => ({
    x: 20 + (index % columns) * (nodeWidth + gapX),
    y: 16 + Math.floor(index / columns) * (nodeHeight + gapY)
  });
  const nodeIndex = new Map<string, number>(visibleNodes.map((node, index): [string, number] => [node.id, index]));
  const selected = visibleNodes.find((node) => node.id === selectedId) ?? null;
  const relatedEdges = selected ? edges.filter((edge) => edge.source === selected.id || edge.target === selected.id) : [];
  const blastRadius = recordValue(data.blast_radius);
  const unresolved = Array.isArray(data.unresolved_references) ? data.unresolved_references : [];
  const limitations = Array.isArray(data.limitations) ? data.limitations : [];

  if (!nodes.length) return <EmptyState title="No dependency nodes found" text="The selected scan contains no explicit dependency references." />;

  return <div className="dependency-graph">
    <div className="dependency-graph-summary">
      <span><b>{nodes.length}</b> assets</span>
      <span><b>{Array.isArray(data.edges) ? data.edges.length : 0}</b> observed links</span>
      <span><b>{unresolved.length}</b> unresolved references</span>
    </div>
    <div className="dependency-canvas" role="region" aria-label="Dependency topology graph">
      <svg viewBox={`0 0 ${width} ${height}`} style={{ width: "100%", minWidth: "720px", height }} role="img" aria-label="Evidence-backed infrastructure dependency graph">
        <defs>
          <marker id="zx-dependency-arrow" markerWidth="8" markerHeight="8" refX="6" refY="3" orient="auto">
            <path d="M0,0 L6,3 L0,6" className="dependency-arrow" />
          </marker>
        </defs>
        {edges.map((edge, index) => {
          const sourceIndex = nodeIndex.get(edge.source);
          const targetIndex = nodeIndex.get(edge.target);
          if (sourceIndex === undefined || targetIndex === undefined) return null;
          const source = position(sourceIndex);
          const target = position(targetIndex);
          return <g key={`${edge.source}-${edge.target}-${index}`}>
            <line x1={source.x + nodeWidth / 2} y1={source.y + nodeHeight / 2} x2={target.x + nodeWidth / 2} y2={target.y + nodeHeight / 2} className="dependency-edge" markerEnd="url(#zx-dependency-arrow)" />
            <title>{edge.relation} · {edge.evidence_field}</title>
          </g>;
        })}
        {visibleNodes.map((node, index) => {
          const point = position(index);
          const isSelected = selectedId === node.id;
          return <g key={node.id} role="button" tabIndex={0} aria-pressed={isSelected} aria-label={`Select ${node.name}`} onClick={() => setSelectedId(isSelected ? null : node.id)} onKeyDown={(event) => {
            if (event.key === "Enter" || event.key === " ") {
              event.preventDefault();
              setSelectedId(isSelected ? null : node.id);
            }
          }}>
            <rect x={point.x} y={point.y} width={nodeWidth} height={nodeHeight} rx="9" className={isSelected ? "dependency-node selected" : "dependency-node"} />
            <text x={point.x + 12} y={point.y + 27} className="dependency-node-title">{node.name.length > 27 ? node.name.slice(0, 26) + "…" : node.name}</text>
            <text x={point.x + 12} y={point.y + 48} className="dependency-node-meta">{node.type} · {node.provider}</text>
          </g>;
        })}
      </svg>
    </div>
    {nodes.length > visibleNodes.length && <p className="analysis-note">Showing the first {visibleNodes.length} of {nodes.length} assets. Export the report for the complete evidence set.</p>}
    {selected && <div className="dependency-selection">
      <div><b>{selected.name}</b><small>{selected.type} · {selected.provider} · {selected.id}</small></div>
      <span>Blast radius: <b>{String(blastRadius[selected.id] ?? 0)}</b></span>
      <span>{relatedEdges.length} directly observed links</span>
    </div>}
    {unresolved.length > 0 && <details className="analysis-details">
      <summary>Unresolved references ({unresolved.length})</summary>
      <ul>{unresolved.slice(0, 20).map((item, index) => {
        const row = recordValue(item);
        return <li key={index}>{String(row.source ?? "unknown")} → {String(row.target ?? "unknown")} · {String(row.relation ?? "unknown")}</li>;
      })}</ul>
    </details>}
    {limitations.length > 0 && <ul className="analysis-limitations">{limitations.map((item, index) => <li key={index}>{String(item)}</li>)}</ul>}
    <p className="analysis-note">Links are drawn only from explicit resource identifiers in collected metadata. This is not a validated application call graph.</p>
  </div>;
}

function RiskAnalysisSummary({ data }: { data: Record<string, unknown> }) {
  const counts = recordValue(data.severity_counts);
  const levels = ["critical", "high", "medium", "low"];
  return <div className="analysis-summary">
    <div className="analysis-stat-grid">
      <div><small>Total findings</small><b>{String(data.finding_count ?? "—")}</b></div>
      {levels.map((level) => <div key={level}><small>{level}</small><b>{String(counts[level] ?? 0)}</b></div>)}
    </div>
    <p className="analysis-note">Method: {String(data.method ?? "deterministic evidence-based rules")}. Findings require human validation and are not a certification.</p>
    <details className="analysis-details"><summary>Risk analysis evidence</summary><pre className="json-output">{JSON.stringify(data.findings ?? [], null, 2)}</pre></details>
    {Array.isArray(data.limitations) && <ul className="analysis-limitations">{data.limitations.map((item, index) => <li key={index}>{String(item)}</li>)}</ul>}
  </div>;
}

function BackupAnalysisSummary({ data }: { data: Record<string, unknown> }) {
  const findings = Array.isArray(data.findings) ? data.findings : [];
  return <div className="analysis-summary">
    <div className="analysis-stat-grid">
      <div><small>Backup assets</small><b>{String(data.backup_asset_count ?? "—")}</b></div>
      <div><small>Restore test evidence</small><b>{String(data.restore_test_evidence ?? "not provided")}</b></div>
      <div><small>RPO / RTO</small><b>{String(data.rpo_rto_assessment ?? "not assessed")}</b></div>
      <div><small>Findings</small><b>{findings.length}</b></div>
    </div>
    <p className="analysis-note">Backup configuration is not proof of successful recovery. Restore tests require separate authorization and evidence.</p>
    {findings.length > 0 && <details className="analysis-details"><summary>Backup findings ({findings.length})</summary><pre className="json-output">{JSON.stringify(findings, null, 2)}</pre></details>}
    {Array.isArray(data.limitations) && <ul className="analysis-limitations">{data.limitations.map((item, index) => <li key={index}>{String(item)}</li>)}</ul>}
  </div>;
}

function ExportCard({ icon: Icon, title, text, onClick }: { icon: typeof FileBarChart2; title: string; text: string; onClick: () => void }) {
  return <button className="export-card" onClick={onClick}><div className="export-icon"><Icon size={19} /></div><div><b>{title}</b><p>{text}</p></div><ArrowDownToLine size={17} /></button>;
}

function AuditPanel({ connected, apiKey, apiBase }: { connected: boolean; apiKey: string; apiBase: string }) {
  const [events, setEvents] = useState<Array<{ action: string; resource_id: string | null; created_at: string; event_data: Record<string, unknown> }>>([]);
  const [error, setError] = useState("");
  useEffect(() => {
    if (!connected) return;
    let cancelled = false;
    request<{ events: typeof events }>("/api/v1/cloud-discovery/audit/events", apiKey, {}, apiBase)
      .then((result) => { if (!cancelled) { setEvents(result.events ?? []); setError(""); } })
      .catch((err: unknown) => { if (!cancelled) setError(err instanceof Error ? err.message : "Audit API unavailable."); });
    return () => { cancelled = true; };
  }, [connected, apiKey, apiBase]);
  if (!connected) return <section className="panel"><EmptyState title="API connection required" text="Connect with a tenant API key or enterprise SSO to retrieve audit events." /></section>;
  if (error) return <section className="panel"><EmptyState title="Audit access unavailable" text={error} /></section>;
  return <section className="panel"><PanelHeader title="Tenant audit events" subtitle="Latest events returned by the backend (up to 100)." />
    {events.length ? <div className="audit-list">{events.map((event, index) => <div className="audit-row" key={`${event.created_at}-${index}`}><span className="audit-dot" /><div><b>{event.action}</b><small>{event.resource_id ?? "No resource ID"} · {formatDate(event.created_at)}</small></div></div>)}</div> : <EmptyState title="No audit events" text="No audit events were returned for this tenant." />}
  </section>;
}

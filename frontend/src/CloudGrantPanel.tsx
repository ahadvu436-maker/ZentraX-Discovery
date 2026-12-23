import { useCallback, useEffect, useState } from "react";
import { AlertTriangle, CheckCircle2, RefreshCw, ShieldCheck, XCircle } from "lucide-react";
import { request } from "./api";

type Provider = "aws" | "azure" | "gcp";
type Grant = {
  grant_id: string;
  authorization_reference: string;
  provider: Provider;
  approved_by: string;
  expires_at: string;
  scope: { account_id?: string | null; regions?: string[]; subscription_ids?: string[]; project_ids?: string[] };
  allowed_actions: string[];
};

type Props = { apiKey: string; apiBase: string; selectedGrantId: string; onSelect: (id: string) => void };

export default function CloudGrantPanel({ apiKey, apiBase, selectedGrantId, onSelect }: Props) {
  const [grants, setGrants] = useState<Grant[]>([]);
  const [provider, setProvider] = useState<Provider>("aws");
  const [grantId, setGrantId] = useState("");
  const [authorizationReference, setAuthorizationReference] = useState("");
  const [credentialReference, setCredentialReference] = useState("");
  const [approvedBy, setApprovedBy] = useState("");
  const [expiresAt, setExpiresAt] = useState("");
  const [accountId, setAccountId] = useState("");
  const [scope, setScope] = useState("us-east-1");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");

  const load = useCallback(async () => {
    setBusy(true);
    setError("");
    try {
      const result = await request<{ grants: Grant[] }>("/api/v1/cloud-discovery/grants", apiKey, {}, apiBase);
      const rows = result.grants ?? [];
      setGrants(rows);
      if (selectedGrantId && !rows.some((item) => item.grant_id === selectedGrantId)) onSelect("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to load authorization grants.");
    } finally {
      setBusy(false);
    }
  }, [apiKey, apiBase, onSelect, selectedGrantId]);

  useEffect(() => { void load(); }, [load]);

  async function createGrant(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setError("");
    setMessage("");
    const values = scope.split(",").map((item) => item.trim()).filter(Boolean);
    const expiresAtDate = new Date(expiresAt);
    if (!Number.isFinite(expiresAtDate.getTime()) || expiresAtDate.getTime() <= Date.now()) {
      setError("Grant expiry must be a valid future date and time.");
      setBusy(false);
      return;
    }
    const payload = {
      grant_id: grantId.trim(),
      authorization_reference: authorizationReference.trim(),
      provider,
      credential_reference: credentialReference.trim(),
      approved_by: approvedBy.trim(),
      expires_at: expiresAtDate.toISOString(),
      account_id: provider === "aws" ? accountId.trim() : null,
      regions: provider === "aws" ? values : [],
      subscription_ids: provider === "azure" ? values : [],
      project_ids: provider === "gcp" ? values : []
    };
    try {
      const created = await request<Grant>("/api/v1/cloud-discovery/grants", apiKey, {
        method: "POST", body: JSON.stringify(payload)
      }, apiBase);
      setMessage(`Grant ${created.grant_id} created. Select it below to queue a scan.`);
      setGrantId("");
      setAuthorizationReference("");
      setCredentialReference("");
      setApprovedBy("");
      setExpiresAt("");
      await load();
      onSelect(created.grant_id);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Grant creation failed.");
    } finally {
      setBusy(false);
    }
  }

  async function revokeGrant(id: string) {
    if (!window.confirm(`Revoke authorization grant "${id}"? Existing scans are not deleted.`)) return;
    setBusy(true);
    setError("");
    setMessage("");
    try {
      await request<{ grant_id: string; status: string }>(`/api/v1/cloud-discovery/grants/${encodeURIComponent(id)}`, apiKey, { method: "DELETE" }, apiBase);
      if (selectedGrantId === id) onSelect("");
      setMessage(`Grant ${id} revoked.`);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Grant revocation failed.");
    } finally {
      setBusy(false);
    }
  }

  return <section className="panel grant-panel">
    <div className="panel-header">
      <div><h2>Cloud authorization grants</h2><p>Provision, select and revoke customer-approved read-only cloud access.</p></div>
      <button className="secondary-button" type="button" onClick={() => void load()} disabled={busy}><RefreshCw size={14} /> Refresh</button>
    </div>
    <div className="grant-security-note"><ShieldCheck size={15} /> Credential reference only. Never enter cloud secrets, access keys or private keys in this console.</div>
    {error && <p className="grant-message grant-error" role="alert"><AlertTriangle size={14} /> {error}</p>}
    {message && <p className="grant-message grant-success" role="status"><CheckCircle2 size={14} /> {message}</p>}
    <div className="grant-list">
      {grants.length === 0 ? <p className="analysis-note">No grants returned. Creating a grant requires the tenant's security-configuration permission.</p> :
        grants.map((grant) => <div className="grant-row" key={grant.grant_id}>
          <label className="grant-select"><input type="radio" name="selected-cloud-grant" checked={selectedGrantId === grant.grant_id} onChange={() => onSelect(grant.grant_id)} />
            <span><b>{grant.grant_id}</b><small>{grant.provider.toUpperCase()} · {grant.authorization_reference} · expires {new Date(grant.expires_at).toLocaleString()}</small></span>
          </label>
          <button className="grant-revoke" type="button" onClick={() => void revokeGrant(grant.grant_id)} disabled={busy} aria-label={`Revoke ${grant.grant_id}`}><XCircle size={15} /> Revoke</button>
        </div>)}
    </div>
    <details className="analysis-details">
      <summary>Create a new authorization grant</summary>
      <form className="grant-form" onSubmit={createGrant}>
        <label>Grant ID<input value={grantId} onChange={(e) => setGrantId(e.target.value)} required maxLength={200} /></label>
        <label>Customer authorization / ticket reference<input value={authorizationReference} onChange={(e) => setAuthorizationReference(e.target.value)} required maxLength={200} /></label>
        <label>Provider<select value={provider} onChange={(e) => { setProvider(e.target.value as Provider); setScope(e.target.value === "aws" ? "us-east-1" : ""); }}><option value="aws">AWS</option><option value="azure">Azure</option><option value="gcp">Google Cloud</option></select></label>
        {provider === "aws" && <label>12-digit AWS account ID<input value={accountId} onChange={(e) => setAccountId(e.target.value)} inputMode="numeric" pattern="[0-9]{12}" required /></label>}
        <label>Credential reference in server-side secret manager<input value={credentialReference} onChange={(e) => setCredentialReference(e.target.value)} required maxLength={512} placeholder="Secret ARN / vault reference; not the secret value" /></label>
        <label>Approved by (customer approver)<input value={approvedBy} onChange={(e) => setApprovedBy(e.target.value)} required maxLength={200} /></label>
        <label>Grant expiry (local time)<input type="datetime-local" value={expiresAt} onChange={(e) => setExpiresAt(e.target.value)} required /></label>
        <label>{provider === "aws" ? "Approved AWS regions" : provider === "azure" ? "Approved subscription IDs" : "Approved GCP project IDs"}<input value={scope} onChange={(e) => setScope(e.target.value)} required placeholder="Comma-separated, exact authorized scope" /></label>
        <button className="primary-button" type="submit" disabled={busy}>{busy ? "Saving…" : "Create authorization grant"}</button>
      </form>
    </details>
    <p className="table-footnote">Grant creation records an approval reference and a secret-manager reference; it does not validate the provider credential or prove that a live scan can run.</p>
  </section>;
}

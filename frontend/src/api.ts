export type Scan = {
  scan_id: string;
  status: string;
  scope: string[] | Record<string, unknown>;
  created_at: string;
  provider?: string | null;
  job_id?: string | null;
  job_status?: string | null;
};

export type Asset = {
  id: string;
  name: string;
  type: string;
  provider: string;
  region: string | null;
  criticality: string;
  metadata: Record<string, unknown>;
};

export type Finding = {
  id: string;
  severity: string;
  title: string;
  description: string;
  evidence: Record<string, unknown>;
  recommendation: string;
};

export class ApiError extends Error {
  constructor(message: string, public readonly status?: number) {
    super(message);
    this.name = "ApiError";
  }
}

export async function request<T>(
  path: string,
  apiKey: string,
  options: RequestInit = {},
  apiBase = ""
): Promise<T> {
  const response = await fetch(`${apiBase.replace(/\/$/, "")}${path}`, {
    ...options,
    credentials: "include",
    headers: {
      Accept: "application/json",
      "X-API-Key": apiKey,
      ...(options.body ? { "Content-Type": "application/json" } : {}),
      ...options.headers
    }
  });
  if (!response.ok) {
    const body = await response.json().catch(() => null) as { detail?: string } | null;
    throw new ApiError(body?.detail ?? `API request failed (${response.status})`, response.status);
  }
  return response.json() as Promise<T>;
}

export async function downloadReport(
  scanId: string,
  format: "csv" | "pdf",
  apiKey: string,
  apiBase = ""
): Promise<void> {
  const response = await fetch(
    `${apiBase.replace(/\/$/, "")}/api/v1/cloud-discovery/scans/${encodeURIComponent(scanId)}/report.${format}`,
    { credentials: "include", headers: { "X-API-Key": apiKey } }
  );
  if (!response.ok) throw new ApiError(`Report export failed (${response.status})`, response.status);
  const blob = await response.blob();
  const objectUrl = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = objectUrl;
  link.download = `zentrax-discovery-${scanId}.${format}`;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(objectUrl);
}
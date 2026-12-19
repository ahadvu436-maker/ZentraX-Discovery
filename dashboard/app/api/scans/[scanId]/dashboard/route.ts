import { NextRequest, NextResponse } from "next/server";

export const runtime = "nodejs";

type Context = { params: Promise<{ scanId: string }> };

export async function GET(request: NextRequest, context: Context) {
  const { scanId } = await context.params;
  if (!/^[0-9a-fA-F-]{36}$/.test(scanId)) return NextResponse.json({ detail: "Invalid scan identifier." }, { status: 400 });
  const base = process.env.ZENTRAX_API_BASE_URL?.replace(/\\/$/, "");
  const key = request.headers.get("x-api-key");
  if (!base) return NextResponse.json({ detail: "Dashboard API is not configured on the server." }, { status: 503 });
  if (!key) return NextResponse.json({ detail: "Tenant API key is required." }, { status: 401 });
  try {
    const upstream = await fetch(`${base}/api/v1/scans/${encodeURIComponent(scanId)}/dashboard`, { headers: { "X-API-Key": key }, cache: "no-store" });
    const body = await upstream.text();
    return new NextResponse(body, { status: upstream.status, headers: { "content-type": upstream.headers.get("content-type") ?? "application/json", "cache-control": "no-store" } });
  } catch {
    return NextResponse.json({ detail: "Could not reach the configured Discovery API." }, { status: 502 });
  }
}

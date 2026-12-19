import type { ExternalLSBAnalysis, FullScan, HistoryItem, HistoryPage, SanitizationReport, Steganography, SupportedFormats } from "./types";

const API_BASE = import.meta.env.VITE_API_BASE_URL || "http://127.0.0.1:8000/api";

export class ApiError extends Error { constructor(message: string, public code?: string) { super(message); } }

async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  let response: Response;
  try { response = await fetch(`${API_BASE}${path}`, options); }
  catch { throw new ApiError("Unable to reach VeilScan. Confirm that the backend is running.", "network_error"); }
  if (!response.ok) {
    const body = await response.json().catch(() => ({}));
    throw new ApiError(body.detail || `Request failed (${response.status}).`, body.code);
  }
  if (response.status === 204) return undefined as T;
  return response.json() as Promise<T>;
}

function fileBody(file: File, extras?: Record<string, string>) {
  const body = new FormData(); body.append("file", file); Object.entries(extras || {}).forEach(([key, value]) => body.append(key, value)); return body;
}

export const api = {
  supportedFormats: () => request<SupportedFormats>("/scan/supported-formats"),
  fullScan: (file: File) => request<FullScan>("/scan/full", { method: "POST", body: fileBody(file) }),
  history: (page = 1, pageSize = 20) => request<HistoryPage>(`/history?page=${page}&page_size=${pageSize}`),
  historyItem: (id: string) => request<HistoryItem>(`/history/${id}`),
  deleteHistory: (id: string) => request<void>(`/history/${id}`, { method: "DELETE" }),
  clearHistory: () => request<{ deleted: number }>("/history", { method: "DELETE" }),
  detect: (file: File) => request<Steganography>("/steganography/detect", { method: "POST", body: fileBody(file) }),
  externalLsb: (file: File, passphrase?: string) => request<ExternalLSBAnalysis>("/steganography/external-lsb", { method: "POST", body: fileBody(file, passphrase ? { passphrase } : undefined) }),
  async download(path: string, file: File, extras?: Record<string, string>) {
    let response: Response;
    try { response = await fetch(`${API_BASE}${path}`, { method: "POST", body: fileBody(file, extras) }); }
    catch { throw new ApiError("Unable to reach VeilScan. Confirm that the backend is running.", "network_error"); }
    if (!response.ok) { const body = await response.json().catch(() => ({})); throw new ApiError(body.detail || "Download request failed.", body.code); }
    const filename = response.headers.get("content-disposition")?.match(/filename="?([^";]+)"?/)?.[1] || "veilscan-download";
    const reportHeader = response.headers.get("x-veilscan-sanitization-report");
    const blob = await response.blob();
    const url = URL.createObjectURL(blob); const anchor = document.createElement("a"); anchor.href = url; anchor.download = filename; anchor.click(); URL.revokeObjectURL(url);
    return { filename, report: reportHeader ? JSON.parse(reportHeader) as SanitizationReport : undefined, capacity: response.headers.get("x-veilscan-capacity-bytes") };
  },
};

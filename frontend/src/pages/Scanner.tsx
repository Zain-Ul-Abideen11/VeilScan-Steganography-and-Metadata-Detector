import { ScanSearch, ShieldAlert } from "lucide-react";
import { motion } from "framer-motion";
import { useState } from "react";
import { FileDropzone } from "../components/FileDropzone";
import { ResultDashboard } from "../components/ResultDashboard";
import { Button } from "../components/ui/button";
import { Card } from "../components/ui/card";
import { api, ApiError } from "../lib/api";
import type { FullScan, SupportedFormats } from "../lib/types";

export function Scanner({ formats, onScan, onNotice }: { formats: SupportedFormats | null; onScan: () => void; onNotice: (message: string, type: "success" | "error") => void }) {
  const [file, setFile] = useState<File | null>(null); const [result, setResult] = useState<FullScan | null>(null); const [busy, setBusy] = useState(false); const limit = formats?.max_upload_bytes || 10 * 1024 * 1024;
  const select = (chosen: File) => { if (chosen.size > limit) { onNotice(`This file exceeds the ${(limit / 1024 / 1024).toFixed(0)} MB upload limit.`, "error"); return; } setFile(chosen); setResult(null); };
  const scan = async () => { if (!file) return; setBusy(true); try { setResult(await api.fullScan(file)); onScan(); onNotice("Deterministic file analysis complete.", "success"); } catch (error) { onNotice(error instanceof ApiError ? error.message : "Scan failed.", "error"); } finally { setBusy(false); } };
  return <div className="page-stack"><header className="page-heading"><p className="eyebrow">FULL FORENSIC WORKFLOW</p><h1>Scan a file before it leaves your hands.</h1><p>Metadata, deterministic risk, image steganography checks, and optional AI explanations in one workflow.</p></header>{!result ? <Card className="scanner-card"><FileDropzone accept=".jpg,.jpeg,.png,.tif,.tiff,.webp,.pdf,.docx" onFile={select} disabled={busy} label={file ? file.name : "Drop an image or document"} hint={`JPG, PNG, TIFF, WebP, PDF, DOCX · up to ${(limit / 1024 / 1024).toFixed(0)} MB`} />{file && <div className="file-selected"><span><ScanSearch size={18} />{file.name}<small>{(file.size / 1024).toFixed(1)} KB</small></span><Button onClick={scan} disabled={busy}>{busy ? "Scanning securely…" : "Run full scan"}</Button></div>}{busy && <div className="progress"><span /><p>Validating, extracting metadata, and applying deterministic rules…</p></div>}<div className="scanner-note"><ShieldAlert size={17} /><span>Your original file is processed temporarily by the backend and is never overwritten.</span></div></Card> : <><Button variant="ghost" onClick={() => { setResult(null); setFile(null); }}>← Scan another file</Button><ResultDashboard result={result} file={file!} onNotice={onNotice} /></>}</div>;
}

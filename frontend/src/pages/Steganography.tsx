import { Download, Eye, KeyRound, LockKeyhole, ScanSearch } from "lucide-react";
import { motion } from "framer-motion";
import type { ReactNode } from "react";
import { useState } from "react";
import { FileDropzone } from "../components/FileDropzone";
import { Badge } from "../components/ui/badge";
import { Button } from "../components/ui/button";
import { Card } from "../components/ui/card";
import { api, ApiError } from "../lib/api";
import type { ExternalLSBAnalysis, Steganography as StegoResult } from "../lib/types";

type Mode = "hide" | "detect" | "external";
type AnalysisResult = StegoResult | ExternalLSBAnalysis;

export function Steganography({ onNotice }: { onNotice: (message: string, type: "success" | "error") => void }) {
  const [mode, setMode] = useState<Mode>("hide");
  const [file, setFile] = useState<File | null>(null);
  const [message, setMessage] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<AnalysisResult | null>(null);
  const [capacity, setCapacity] = useState<string | null>(null);
  const reset = () => { setFile(null); setResult(null); setCapacity(null); setPassphrase(""); };
  const run = async () => {
    if (!file) return;
    setBusy(true);
    try {
      if (mode === "hide") {
        const response = await api.download("/steganography/hide", file, { message });
        setCapacity(response.capacity);
        onNotice(`${response.filename} downloaded.`, "success");
      } else if (mode === "detect") {
        setResult(await api.detect(file));
        onNotice("VeilScan format analysis complete.", "success");
      } else {
        setResult(await api.externalLsb(file, passphrase || undefined));
        onNotice("External LSB analysis complete.", "success");
      }
    } catch (error) { onNotice(error instanceof ApiError ? error.message : "Steganography request failed.", "error"); }
    finally { setBusy(false); }
  };
  const accept = mode === "hide" ? ".png" : ".jpg,.jpeg,.png,.tif,.tiff,.webp";
  const title = mode === "hide" ? "Drop a PNG carrier" : mode === "detect" ? "Drop an image to inspect" : "Drop an image for external LSB analysis";
  return <div className="page-stack">
    <header className="page-heading"><p className="eyebrow">CONTROLLED LSB ANALYSIS</p><h1>Steganography lab</h1><p>Use VeilScan’s known-format detector for checksum-verified payloads, or External LSB Analysis for cautious testing of common sequential third-party patterns.</p></header>
    <div className="mode-switch"><ModeButton active={mode === "hide"} click={() => { setMode("hide"); reset(); }}><LockKeyhole size={16} /> Hide message</ModeButton><ModeButton active={mode === "detect"} click={() => { setMode("detect"); reset(); }}><Eye size={16} /> VeilScan detect</ModeButton><ModeButton active={mode === "external"} click={() => { setMode("external"); reset(); }}><ScanSearch size={16} /> External LSB</ModeButton></div>
    <Card className="stego-card"><FileDropzone accept={accept} onFile={(value) => { setFile(value); setResult(null); }} label={file?.name || title} hint={mode === "hide" ? "PNG only — an imperceptible RGB-LSB change is applied" : mode === "external" ? "Tests selected RGB/BGR/channel orders, pixel traversals, bit planes, byte orders, and framed UTF-8 text" : "JPG, PNG, TIFF, or WebP"} disabled={busy} />
      {mode === "hide" && <label className="message-label">Secret message<textarea value={message} maxLength={5000} placeholder="Enter text to embed…" onChange={(event) => setMessage(event.target.value)} /><small>Payload capacity is verified by the backend before any image is created.</small></label>}
      {mode === "external" && <label className="message-label">Optional passphrase <span className="input-with-icon"><KeyRound size={15} /><input type="password" value={passphrase} placeholder="Only used if a supported encryption envelope is recognised" onChange={(event) => setPassphrase(event.target.value)} /></span><small>It is never sent to AI or logged. VeilScan does not claim decryption unless a supported authenticated format is identified.</small></label>}
      <Button onClick={run} disabled={!file || busy || (mode === "hide" && !message.trim())}>{busy ? "Processing…" : mode === "hide" ? <><Download size={16} /> Create & download PNG</> : <><ScanSearch size={16} /> {mode === "external" ? "Run external LSB analysis" : "Analyze image"}</>}</Button>{capacity && <p className="success-line">Generated successfully. Carrier capacity: {capacity} bytes.</p>}</Card>
    {result && <Analysis result={result} external={mode === "external"} />}</div>;
}

function ModeButton({ active, click, children }: { active: boolean; click: () => void; children: ReactNode }) { return <button className={active ? "active" : ""} onClick={click}>{children}</button>; }

function Analysis({ result, external }: { result: AnalysisResult; external: boolean }) {
  const externalResult = external ? result as ExternalLSBAnalysis : null;
  return <motion.div initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }} className="stego-results"><Card><div className="card-title"><div><p className="eyebrow">DETECTION STATUS</p><h3>{result.detection_status.replace(/_/g, " ")}</h3></div><Badge value={`${result.confidence_score} evidence`} /></div><p>{result.confidence_basis}</p>{result.extracted_message && <p className="extracted">Confirmed extracted text: {result.extracted_message}</p>}{externalResult?.extraction_method && <p className="method-line"><strong>Confirmed method:</strong> {externalResult.extraction_method}</p>}{externalResult && <p className="method-line"><strong>Passphrase:</strong> {externalResult.passphrase_note}</p>}<h4>Indicators</h4><ul className="recommendations">{result.suspicious_indicators.length ? result.suspicious_indicators.map((item) => <li key={item}>{item}</li>) : <li>No selected statistical indicator was triggered.</li>}</ul></Card><Card><p className="eyebrow">STATISTICAL DETAILS</p><pre>{JSON.stringify(result.analysis_details, null, 2)}</pre><h4>Limitations</h4>{result.limitations.map((item) => <p className="muted" key={item}>{item}</p>)}</Card></motion.div>;
}

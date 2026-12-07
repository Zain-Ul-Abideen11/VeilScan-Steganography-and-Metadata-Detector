import { FileUp, UploadCloud } from "lucide-react";
import { useRef, useState } from "react";
import { Button } from "./ui/button";

export function FileDropzone({ accept, onFile, label = "Drop a file here", hint, disabled = false }: { accept: string; onFile: (file: File) => void; label?: string; hint?: string; disabled?: boolean }) {
  const input = useRef<HTMLInputElement>(null); const [over, setOver] = useState(false);
  const pick = (files: FileList | null) => { if (files?.[0]) onFile(files[0]); };
  return <div className={`dropzone ${over ? "dropzone-over" : ""} ${disabled ? "dropzone-disabled" : ""}`} onDragOver={(e) => { e.preventDefault(); setOver(true); }} onDragLeave={() => setOver(false)} onDrop={(e) => { e.preventDefault(); setOver(false); pick(e.dataTransfer.files); }}>
    <input ref={input} type="file" accept={accept} onChange={(e) => pick(e.target.files)} hidden />
    <span className="drop-icon"><UploadCloud size={25} /></span><strong>{label}</strong><span>{hint || "Drag and drop, or browse from your device"}</span>
    <Button variant="secondary" type="button" disabled={disabled} onClick={() => input.current?.click()}><FileUp size={16} /> Browse files</Button>
  </div>;
}

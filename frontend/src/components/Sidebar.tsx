import { Activity, BookOpen, FileScan, FlaskConical, History, LayoutDashboard, Menu, Settings, X } from "lucide-react";
import { motion } from "framer-motion";

export type Page = "dashboard" | "scanner" | "steganography" | "history" | "about" | "settings";
const items: { page: Page; label: string; icon: typeof LayoutDashboard }[] = [
  { page: "dashboard", label: "Overview", icon: LayoutDashboard }, { page: "scanner", label: "File scanner", icon: FileScan },
  { page: "steganography", label: "Stego lab", icon: FlaskConical }, { page: "history", label: "Scan history", icon: History },
  { page: "about", label: "About VeilScan", icon: BookOpen }, { page: "settings", label: "Settings", icon: Settings },
];
export function Sidebar({ page, setPage, open, setOpen }: { page: Page; setPage: (page: Page) => void; open: boolean; setOpen: (open: boolean) => void }) {
  return <>
    <button className="mobile-menu" aria-label="Open navigation" onClick={() => setOpen(true)}><Menu size={20} /></button>
    {open && <button className="backdrop" aria-label="Close navigation" onClick={() => setOpen(false)} />}
    <aside className={`sidebar ${open ? "sidebar-open" : ""}`}>
      <div className="brand"><span className="brand-mark"><Activity size={18} /></span><span>Veil<span>Scan</span></span><button className="close-menu" onClick={() => setOpen(false)}><X size={18} /></button></div>
      <p className="workspace-label">PRIVACY WORKSPACE</p>
      <nav>{items.map(({ page: target, label, icon: Icon }) => <button key={target} onClick={() => { setPage(target); setOpen(false); }} className={`nav-item ${page === target ? "nav-active" : ""}`}><Icon size={17} />{label}{page === target && <motion.span layoutId="nav" className="nav-pip" />}</button>)}</nav>
      <div className="sidebar-footer"><span className="status-dot" />Deterministic analysis</div>
    </aside>
  </>;
}

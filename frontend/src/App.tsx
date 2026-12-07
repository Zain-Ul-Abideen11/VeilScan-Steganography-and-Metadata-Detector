import { AnimatePresence } from "framer-motion";
import { useCallback, useEffect, useState } from "react";
import { Sidebar, type Page } from "./components/Sidebar";
import { Toast } from "./components/Toast";
import { api } from "./lib/api";
import type { HistoryPage, SupportedFormats } from "./lib/types";
import { About } from "./pages/About";
import { Dashboard } from "./pages/Dashboard";
import { History } from "./pages/History";
import { Scanner } from "./pages/Scanner";
import { Settings } from "./pages/Settings";
import { Steganography } from "./pages/Steganography";

export default function App() {
  const [page, setPage] = useState<Page>("dashboard"); const [navOpen, setNavOpen] = useState(false); const [formats, setFormats] = useState<SupportedFormats | null>(null); const [history, setHistory] = useState<HistoryPage | null>(null); const [toast, setToast] = useState<{ message: string; type: "success" | "error" } | null>(null);
  const refresh = useCallback(async () => { try { setHistory(await api.history()); } catch (error) { setToast({ message: error instanceof Error ? error.message : "Could not load history.", type: "error" }); } }, []);
  useEffect(() => { api.supportedFormats().then(setFormats).catch((error) => setToast({ message: error instanceof Error ? error.message : "Could not load formats.", type: "error" })); void refresh(); }, [refresh]);
  const notice = (message: string, type: "success" | "error") => setToast({ message, type });
  const content = { dashboard: <Dashboard history={history} formats={formats} go={setPage} />, scanner: <Scanner formats={formats} onScan={() => { void refresh(); }} onNotice={notice} />, steganography: <Steganography onNotice={notice} />, history: <History history={history} refresh={refresh} onNotice={notice} />, about: <About />, settings: <Settings /> }[page];
  return <div className="app-shell"><Sidebar page={page} setPage={setPage} open={navOpen} setOpen={setNavOpen} /><main><div className="topline"><span>VEILSCAN / {page.replace(/_/g, " ")}</span><span className="live"><i /> Backend-connected</span></div><AnimatePresence mode="wait">{content}</AnimatePresence></main>{toast && <Toast {...toast} close={() => setToast(null)} />}</div>;
}

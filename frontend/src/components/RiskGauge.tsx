import { RadialBar, RadialBarChart, ResponsiveContainer } from "recharts";
import type { Verdict } from "../lib/types";

const color: Record<Verdict, string> = { SAFE: "#99c27a", LOW: "#c9c48a", MEDIUM: "#e69a63", HIGH: "#d96c69" };
export function RiskGauge({ score, verdict }: { score: number; verdict: Verdict }) {
  return <div className="gauge"><ResponsiveContainer width="100%" height={180}><RadialBarChart cx="50%" cy="56%" innerRadius="67%" outerRadius="94%" startAngle={205} endAngle={-25} barSize={12} data={[{ value: score, fill: color[verdict] }]}><RadialBar background={{ fill: "#2d2d29" }} dataKey="value" cornerRadius={10} /></RadialBarChart></ResponsiveContainer><div className="gauge-center"><strong>{score}</strong><span>/ 100</span><em>{verdict}</em></div></div>;
}

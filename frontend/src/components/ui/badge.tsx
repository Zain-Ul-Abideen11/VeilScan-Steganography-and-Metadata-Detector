import type { Verdict } from "../../lib/types";
export function Badge({ value }: { value: Verdict | string }) {
  const normalized = value.toLowerCase().replace(/_/g, "-");
  return <span className={`badge badge-${normalized}`}>{value.replace(/_/g, " ")}</span>;
}

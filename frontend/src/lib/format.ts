/** Formatting helpers shared by the dashboard pages. */

// ---------------------------------------------------------

export function formatTime(value: string | null | undefined) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "—" : date.toLocaleString();
}

export function timeAgo(value: string | null | undefined) {
  if (!value) return "Never";
  const seconds = Math.max(0, (Date.now() - new Date(value).getTime()) / 1000);
  if (seconds < 60) return "Just now";
  if (seconds < 3600) return `${Math.floor(seconds / 60)} min ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)} h ago`;
  return `${Math.floor(seconds / 86400)} d ago`;
}

export function readable(value: string | null | undefined) {
  return (value ?? "").replace(/_/g, " ").toLowerCase();
}

export function severityLabel(value: number) {
  if (value >= 5) return "Critical";
  if (value >= 4) return "High";
  if (value >= 3) return "Medium";
  if (value >= 2) return "Low";
  return "Info";
}

export function errorText(err: unknown, fallback: string) {
  return err instanceof Error ? err.message : fallback;
}

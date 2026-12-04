import { useCallback, useEffect, useState } from "react";
import { FileSearch, RefreshCw } from "lucide-react";

import type { Alert } from "../lib/api";
import { soc } from "../lib/soc";
import {
  Empty,
  ErrorBanner,
  SeverityBadge,
  StatusBadge,
} from "../components/ui";
import { errorText, timeAgo } from "../lib/format";
import { AIPanel, InvestigationPanel } from "./alertTools";
import { AlertDrawer } from "./Alerts";

/**
 * A focused workspace: the queue of alerts still needing attention on
 * the left, and investigation tools for the selected one on the right.
 */
export default function InvestigationsPage({
  canWrite,
  onChanged,
}: {
  canWrite: boolean;
  onChanged: () => void;
}) {
  const [queue, setQueue] = useState<Alert[]>([]);
  const [selected, setSelected] = useState<Alert | null>(null);
  const [details, setDetails] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    setLoading(true);
    setError("");

    try {
      const [open, acknowledged] = await Promise.all([
        soc.alerts("OPEN"),
        soc.alerts("ACKNOWLEDGED"),
      ]);
      const rows = [...open, ...acknowledged].sort(
        (a, b) => b.severity - a.severity || b.id - a.id
      );
      setQueue(rows);
      setSelected((current) => current ?? rows[0] ?? null);
    } catch (err) {
      setError(errorText(err, "Unable to load the alert queue."));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  return (
    <div className="ev-page">
      <ErrorBanner message={error} />

      <div className="ui-split">
        <section className="panel ev-panel ui-queue">
          <div className="ui-section-head">
            <h4>Needs attention ({queue.length})</h4>
            <button className="icon-button" onClick={() => void load()} title="Refresh" disabled={loading}>
              <RefreshCw size={15} className={loading ? "spin" : ""} />
            </button>
          </div>

          {queue.length === 0 ? (
            <Empty icon={<FileSearch size={24} />} title="Queue is empty" text="No open or acknowledged alerts." />
          ) : (
            <ul className="ui-queue-list">
              {queue.map((alert) => (
                <li key={alert.id}>
                  <button
                    className={selected?.id === alert.id ? "ui-queue-active" : ""}
                    onClick={() => setSelected(alert)}
                  >
                    <strong>{alert.title}</strong>
                    <span>
                      <SeverityBadge value={alert.severity} /> <StatusBadge status={alert.status} /> #{alert.id} · {timeAgo(alert.detected_at)}
                    </span>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </section>

        <section className="panel ev-panel">
          {selected ? (
            <>
              <div className="ui-section-head">
                <div>
                  <p className="eyebrow">ALERT #{selected.id} · {selected.source}</p>
                  <h3 className="ui-drawer-title">{selected.title}</h3>
                </div>
                <button className="secondary-button" onClick={() => setDetails(true)}>
                  Open full alert
                </button>
              </div>
              <p className="ev-drawer-message">{selected.description}</p>
              <InvestigationPanel key={`c${selected.id}`} alertId={selected.id} canRun={canWrite} />
              <AIPanel key={`a${selected.id}`} alertId={selected.id} canRun={canWrite} />
              {!canWrite && <p className="ui-muted">Your role can view alerts but not run investigations.</p>}
            </>
          ) : (
            <Empty icon={<FileSearch size={27} />} title="Select an alert" text="Pick an alert from the queue to investigate it." />
          )}
        </section>
      </div>

      {details && selected && (
        <AlertDrawer
          alert={selected}
          canWrite={canWrite}
          onClose={() => setDetails(false)}
          onChanged={(updated) => {
            if (updated) setSelected(updated);
            void load();
            onChanged();
          }}
        />
      )}
    </div>
  );
}

import { useCallback, useEffect, useMemo, useState } from "react";
import { CheckCircle2, MessageSquare, RefreshCw, Search, ShieldAlert, Zap } from "lucide-react";

import { api, type AiReading, type Alert, type SecurityEvent } from "../lib/api";
import { soc, type InvestigationNote, type ResponseAction } from "../lib/soc";
import {
  Drawer,
  Empty,
  ErrorBanner,
  KeyValues,
  Section,
  SeverityBadge,
  StatusBadge,
  SuccessBanner,
  Toolbar,
} from "../components/ui";
import { errorText, formatTime, readable, severityLabel, timeAgo } from "../lib/format";
import {
  AIPanel,
  CreateIncidentModal,
  InvestigationPanel,
  RequestResponseModal,
} from "./alertTools";

export default function AlertsPage({
  canWrite,
  onChanged,
}: {
  canWrite: boolean;
  onChanged: () => void;
}) {
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [search, setSearch] = useState("");
  const [severity, setSeverity] = useState("All");
  const [status, setStatus] = useState("");
  const [selected, setSelected] = useState<Alert | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    setLoading(true);
    setError("");

    try {
      setAlerts(await soc.alerts(status || undefined));
    } catch (err) {
      setError(errorText(err, "Unable to load alerts."));
    } finally {
      setLoading(false);
    }
  }, [status]);

  useEffect(() => {
    void load();
  }, [load]);

  const visible = useMemo(() => {
    const term = search.toLowerCase();

    return alerts.filter((alert) => {
      const matchesSearch =
        !term ||
        alert.title?.toLowerCase().includes(term) ||
        alert.source?.toLowerCase().includes(term) ||
        alert.rule_name?.toLowerCase().includes(term) ||
        String(alert.id).includes(term);

      return matchesSearch && (severity === "All" || severityLabel(alert.severity) === severity);
    });
  }, [alerts, search, severity]);

  function refreshAll() {
    void load();
    onChanged();
  }

  return (
    <div className="ev-page">
      <ErrorBanner message={error} />

      <section className="panel ev-panel">
        <Toolbar>
          <div className="search-box">
            <Search size={17} />
            <input value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Search title, rule, source or #id..." />
          </div>
          <select value={status} onChange={(e) => setStatus(e.target.value)}>
            <option value="">All statuses</option>
            <option value="OPEN">Open</option>
            <option value="ACKNOWLEDGED">Acknowledged</option>
            <option value="RESOLVED">Resolved</option>
          </select>
          <select value={severity} onChange={(e) => setSeverity(e.target.value)}>
            <option>All</option>
            <option>Critical</option>
            <option>High</option>
            <option>Medium</option>
            <option>Low</option>
            <option>Info</option>
          </select>
          <button className="secondary-button" onClick={() => void load()} disabled={loading}>
            <RefreshCw size={15} className={loading ? "spin" : ""} />
            Refresh
          </button>
        </Toolbar>

        <div className="table-info ev-info">
          <span>Showing {visible.length} of {alerts.length} alerts (newest 100)</span>
        </div>

        {visible.length === 0 ? (
          <Empty icon={<CheckCircle2 size={27} />} title={loading ? "Loading alerts..." : "No alerts to show"} text="Nothing matches the current filters." />
        ) : (
          <div className="table-scroll">
            <table className="alert-table ev-table">
              <thead>
                <tr>
                  <th>Alert</th>
                  <th>Source</th>
                  <th>Severity</th>
                  <th>Status</th>
                  <th>Detected</th>
                </tr>
              </thead>
              <tbody>
                {visible.map((alert) => (
                  <tr
                    key={alert.id}
                    className={selected?.id === alert.id ? "ev-row-selected" : ""}
                    onClick={() => setSelected(alert)}
                  >
                    <td className="alert-title-cell">
                      <strong>{alert.title}</strong>
                      <span>{alert.rule_name || alert.alert_type} · #{alert.id}</span>
                    </td>
                    <td>{alert.source}</td>
                    <td><SeverityBadge value={alert.severity} /></td>
                    <td><StatusBadge status={alert.status} /></td>
                    <td className="date-cell">{formatTime(alert.detected_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {selected && (
        <AlertDrawer
          alert={selected}
          canWrite={canWrite}
          onClose={() => setSelected(null)}
          onChanged={(updated) => {
            if (updated) setSelected(updated);
            refreshAll();
          }}
        />
      )}
    </div>
  );
}

// ---------------------------------------------------------
// Alert detail
// ---------------------------------------------------------

export function AlertDrawer({
  alert,
  canWrite,
  onClose,
  onChanged,
}: {
  alert: Alert;
  canWrite: boolean;
  onClose: () => void;
  onChanged: (updated?: Alert) => void;
}) {
  const [event, setEvent] = useState<SecurityEvent | null>(null);
  const [notes, setNotes] = useState<InvestigationNote[]>([]);
  const [responses, setResponses] = useState<ResponseAction[]>([]);
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");
  const [modal, setModal] = useState<"" | "respond" | "incident">("");

  async function explain() {
    setBusy(true);
    setError("");

    try {
      onChanged(await soc.explainAlert(alert.id));
    } catch (err) {
      setError(errorText(err, "SEER could not read this alert."));
    } finally {
      setBusy(false);
    }
  }

  const loadDetails = useCallback(async () => {
    setError("");

    try {
      const [noteRows, responseRows] = await Promise.all([
        soc.notes(alert.id),
        soc.responses({ alert_id: alert.id }),
      ]);
      setNotes(noteRows);
      setResponses(responseRows);
    } catch (err) {
      setError(errorText(err, "Unable to load alert details."));
    }

    if (alert.event_id) {
      api.getEvent(alert.event_id).then(setEvent).catch(() => setEvent(null));
    } else {
      setEvent(null);
    }
  }, [alert.id, alert.event_id]);

  useEffect(() => {
    void loadDetails();
  }, [loadDetails]);

  async function changeStatus(next: string) {
    setBusy(true);
    setError("");

    try {
      const updated = await soc.setAlertStatus(alert.id, next);
      setSuccess(`Alert marked ${readable(next)}.`);
      onChanged(updated);
    } catch (err) {
      setError(errorText(err, "Unable to change the status."));
    } finally {
      setBusy(false);
    }
  }

  async function addNote() {
    if (!note.trim()) return;
    setBusy(true);

    try {
      await soc.addNote(alert.id, note.trim());
      setNote("");
      setNotes(await soc.notes(alert.id));
    } catch (err) {
      setError(errorText(err, "Unable to save the note."));
    } finally {
      setBusy(false);
    }
  }

  const status = alert.status.toUpperCase();

  return (
    <Drawer eyebrow={`ALERT #${alert.id} · ${alert.source}`} title={alert.title} onClose={onClose} wide>
      <div className="ui-badges">
        <SeverityBadge value={alert.severity} />
        <StatusBadge status={alert.status} />
        <span className="ui-muted">Detected {timeAgo(alert.detected_at)}</span>
      </div>

      <ErrorBanner message={error} />
      <SuccessBanner message={success} />

      {canWrite && (
        <div className="ui-actions">
          {status === "OPEN" && (
            <button className="primary-button" disabled={busy} onClick={() => void changeStatus("ACKNOWLEDGED")}>
              Acknowledge
            </button>
          )}
          {status === "ACKNOWLEDGED" && (
            <>
              <button className="primary-button" disabled={busy} onClick={() => void changeStatus("RESOLVED")}>
                Resolve
              </button>
              <button className="secondary-button" disabled={busy} onClick={() => void changeStatus("OPEN")}>
                Reopen
              </button>
            </>
          )}
          <button className="secondary-button" onClick={() => setModal("respond")}>
            <Zap size={14} /> Respond
          </button>
          <button className="secondary-button" onClick={() => setModal("incident")}>
            <ShieldAlert size={14} /> Create incident
          </button>
        </div>
      )}

      <p className="ev-drawer-message">{alert.description}</p>

      <Section
        title="What SEER makes of it"
        actions={
          canWrite && (
            <button className="secondary-button" disabled={busy} onClick={() => void explain()}>
              {alert.ai_recommendation ? "Read it again" : "Ask SEER"}
            </button>
          )
        }
      >
        {alert.ai_recommendation ? (
          <AiReadingView reading={alert.ai_recommendation} />
        ) : (
          <p className="ui-muted">
            No reading yet. SEER reads every alert when it is raised, so this usually
            means the local AI model was not running at the time.
          </p>
        )}
      </Section>

      {event && (
        <Section title="Triggering event">
          <KeyValues
            rows={[
              ["Time", formatTime(event.timestamp)],
              ["Event type", readable(event.event_type)],
              ["Source IP", event.source_ip],
              ["Destination", [event.destination_ip, event.destination_port].filter(Boolean).join(":") || null],
              ["User", event.username],
              ["Host", event.hostname],
              ["Process", event.process_command_line || event.process_name],
              ["MITRE", event.mitre_techniques?.join(", ") || null],
            ]}
          />
        </Section>
      )}

      <Section title="Investigate">
        <InvestigationPanel alertId={alert.id} canRun={canWrite} />
        <AIPanel alertId={alert.id} canRun={canWrite} />
      </Section>

      <Section title={`Responses (${responses.length})`}>
        {responses.length === 0 ? (
          <p className="ui-muted">No responses yet. Use Respond, or set up Response Policies to automate them.</p>
        ) : (
          <ul className="ui-list">
            {responses.map((item) => (
              <li key={item.id}>
                #{item.id} <strong>{readable(item.action_name)}</strong>{" "}
                {typeof item.parameters?.ip === "string" && `→ ${item.parameters.ip} `}
                <StatusBadge status={item.status} />{" "}
                <span className="ui-muted">
                  {item.source === "AUTOMATED" ? "automated" : "analyst"} · {timeAgo(item.requested_at)}
                </span>
                {item.error_message && <div className="ui-error-text">{item.error_message}</div>}
              </li>
            ))}
          </ul>
        )}
      </Section>

      <Section title={`Investigation notes (${notes.length})`}>
        {notes.map((item) => (
          <div className="ui-note" key={item.id}>
            <span className="ui-muted">{formatTime(item.created_at)}</span>
            <p>{item.note}</p>
          </div>
        ))}
        {canWrite && (
          <div className="ui-note-form">
            <textarea
              className="ui-textarea"
              value={note}
              onChange={(e) => setNote(e.target.value)}
              placeholder="Record a finding: what you checked and what you concluded..."
            />
            <button className="secondary-button" onClick={() => void addNote()} disabled={busy || !note.trim()}>
              <MessageSquare size={14} /> Add note
            </button>
          </div>
        )}
      </Section>

      {modal === "respond" && (
        <RequestResponseModal
          alert={alert}
          suggestedIp={event?.source_ip}
          onClose={() => setModal("")}
          onDone={(message) => {
            setModal("");
            setSuccess(message);
            void loadDetails();
          }}
        />
      )}

      {modal === "incident" && (
        <CreateIncidentModal
          alerts={[alert]}
          onClose={() => setModal("")}
          onCreated={(id) => {
            setModal("");
            setSuccess(`Incident #${id} created. Open Incidents to manage it.`);
          }}
        />
      )}
    </Drawer>
  );
}



/**
 * SEER's reading of an alert, in the order a person needs it: what it thinks
 * happened, how sure it is, then what to do about it.
 */
function AiReadingView({ reading }: { reading: AiReading }) {
  const steps = reading.recommended_actions ?? [];

  // When the only suggestion is to do nothing, the useful heading is why
  // it can be left alone, not a list of actions to take.
  const nothingToDo =
    steps.length > 0 && steps.every((step) => step.action_type === "no_action");

  return (
    <div className="ai-reading">
      {reading.summary && <p>{reading.summary}</p>}

      {reading.assessment && (
        <p className="ui-muted">
          Assessment: {readable(reading.assessment)}
          {typeof reading.confidence === "number" &&
            ` \u00b7 confidence ${Math.round(reading.confidence * 100)}%`}
        </p>
      )}

      {steps.length > 0 && (
        <>
          <h5>{nothingToDo ? "Why this can be left alone" : "What SEER suggests"}</h5>
          <ol className="playbook-steps">
            {steps.map((step, index) => (
              <li key={index}>
                <strong>{step.description ?? readable(step.action_type ?? "")}</strong>
                {step.rationale && <p className="ui-muted">{step.rationale}</p>}
              </li>
            ))}
          </ol>
        </>
      )}

      <p className="ui-muted">
        This comes from a local AI model. It is advice to check against the evidence,
        not a decision: nothing runs because the model suggested it.
      </p>
    </div>
  );
}

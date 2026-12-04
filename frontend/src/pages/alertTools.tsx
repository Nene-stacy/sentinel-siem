/**
 * Alert tools shared by the Alerts, Investigations and Incidents pages:
 * correlation, AI analysis, response requests and incident creation.
 */

import { useEffect, useState } from "react";
import { Bot, Search } from "lucide-react";

import type { Alert } from "../lib/api";
import {
  soc,
  type AIAnalysis,
  type InvestigationResult,
  type SoarAction,
  type UserSummary,
} from "../lib/soc";
import {
  ErrorBanner,
  Field,
  KeyValues,
  Modal,
  SeverityBadge,
  StatusBadge,
} from "../components/ui";
import { errorText, formatTime, readable } from "../lib/format";

// ---------------------------------------------------------
// Correlation / investigation
// ---------------------------------------------------------

export function InvestigationPanel({ alertId, canRun }: { alertId: number; canRun: boolean }) {
  const [hours, setHours] = useState(24);
  const [result, setResult] = useState<InvestigationResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function run() {
    setBusy(true);
    setError("");

    try {
      setResult(await soc.investigate(alertId, hours));
    } catch (err) {
      setError(errorText(err, "The investigation failed."));
    } finally {
      setBusy(false);
    }
  }

  const correlation = result?.correlation;

  return (
    <div className="ui-tool">
      <div className="ui-tool-head">
        <div>
          <strong>Correlate activity</strong>
          <span>Find other events and alerts with the same IP, user or host.</span>
        </div>
        {canRun && (
          <div className="ui-inline">
            <select className="ui-select" value={hours} onChange={(e) => setHours(Number(e.target.value))}>
              <option value={1}>Last hour</option>
              <option value={6}>Last 6 hours</option>
              <option value={24}>Last 24 hours</option>
              <option value={72}>Last 3 days</option>
              <option value={168}>Last 7 days</option>
            </select>
            <button className="secondary-button" onClick={() => void run()} disabled={busy}>
              <Search size={14} />
              {busy ? "Searching..." : "Investigate"}
            </button>
          </div>
        )}
      </div>

      <ErrorBanner message={error} />

      {correlation && (
        <div className="ui-tool-body">
          <KeyValues
            rows={[
              ["Indicators", Object.entries(correlation.indicators)
                .filter(([, value]) => value)
                .map(([key, value]) => `${readable(key)}: ${value}`)
                .join(" · ") || "None"],
              ["Related events", correlation.related_event_count],
              ["Related alerts", correlation.related_alert_count],
            ]}
          />

          {correlation.related_alerts.length > 0 && (
            <>
              <h5>Related alerts</h5>
              <ul className="ui-list">
                {correlation.related_alerts.map((item) => (
                  <li key={item.alert_id}>
                    <SeverityBadge value={item.severity} /> #{item.alert_id} {item.title}{" "}
                    <StatusBadge status={item.status} />
                  </li>
                ))}
              </ul>
            </>
          )}

          {correlation.related_events.length > 0 && (
            <>
              <h5>Related events (latest {Math.min(10, correlation.related_events.length)})</h5>
              <ul className="ui-list ui-list-mono">
                {correlation.related_events.slice(0, 10).map((item) => (
                  <li key={item.event_id}>
                    {formatTime(item.timestamp)} · {readable(item.event_type)} ·{" "}
                    {[item.source_ip, item.username, item.hostname].filter(Boolean).join(" · ")}
                  </li>
                ))}
              </ul>
            </>
          )}

          {result.next_steps.length > 0 && (
            <>
              <h5>Suggested next steps</h5>
              <ul className="ui-list">
                {result.next_steps.map((step) => <li key={step}>{step}</li>)}
              </ul>
            </>
          )}

          {result.limitations.length > 0 && (
            <p className="ui-muted">Limitations: {result.limitations.join(" ")}</p>
          )}
        </div>
      )}
    </div>
  );
}

// ---------------------------------------------------------
// AI analysis
// ---------------------------------------------------------

export function AIPanel({ alertId, canRun }: { alertId: number; canRun: boolean }) {
  const [result, setResult] = useState<AIAnalysis | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function run() {
    setBusy(true);
    setError("");

    try {
      setResult(await soc.analyze(alertId));
    } catch (err) {
      setError(errorText(err, "The AI analysis failed."));
    } finally {
      setBusy(false);
    }
  }

  const analysis = result?.analysis;

  return (
    <div className="ui-tool">
      <div className="ui-tool-head">
        <div>
          <strong>AI analysis</strong>
          <span>Local AI assessment. Advisory only: it never acts on its own.</span>
        </div>
        {canRun && (
          <button className="secondary-button" onClick={() => void run()} disabled={busy}>
            <Bot size={14} />
            {busy ? "Analyzing (can take a minute)..." : "Analyze"}
          </button>
        )}
      </div>

      <ErrorBanner message={error} />

      {analysis && (
        <div className="ui-tool-body">
          <KeyValues
            rows={[
              ["Assessment", readable(analysis.assessment)],
              ["Confidence", `${Math.round(analysis.confidence * 100)}%`],
              ["Suggested severity", <SeverityBadge key="s" value={analysis.severity_assessment} />],
              ["Model", result.model],
            ]}
          />
          <p className="ui-paragraph">{analysis.summary}</p>

          {analysis.evidence.length > 0 && (
            <>
              <h5>Evidence</h5>
              <ul className="ui-list">{analysis.evidence.map((item) => <li key={item}>{item}</li>)}</ul>
            </>
          )}

          {analysis.recommended_actions.length > 0 && (
            <>
              <h5>Recommended actions</h5>
              <ul className="ui-list">
                {analysis.recommended_actions.map((item) => (
                  <li key={item.action_type + item.description}>
                    <strong>{readable(item.action_type)}</strong> ({item.risk_level} risk): {item.description}
                    <span className="ui-muted"> {item.rationale}</span>
                  </li>
                ))}
              </ul>
            </>
          )}
        </div>
      )}
    </div>
  );
}

// ---------------------------------------------------------
// Request a response for an alert
// ---------------------------------------------------------

export function RequestResponseModal({
  alert,
  incidentId,
  suggestedIp,
  onClose,
  onDone,
}: {
  alert: Alert;
  incidentId?: number | null;
  suggestedIp?: string | null;
  onClose: () => void;
  onDone: (message: string) => void;
}) {
  const [actions, setActions] = useState<SoarAction[]>([]);
  const [action, setAction] = useState("block_ip");
  const [ip, setIp] = useState(suggestedIp ?? "");
  const [agents, setAgents] = useState("");
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    soc
      .actions()
      .then((list) => setActions(list.filter((item) => item.implemented)))
      .catch((err) => setError(errorText(err, "Unable to load actions.")));
  }, []);

  const selected = actions.find((item) => item.name === action);

  async function submit() {
    setBusy(true);
    setError("");

    const parameters: Record<string, unknown> = {};

    if (action === "block_ip") {
      if (ip.trim()) parameters.ip = ip.trim();
      const ids = agents.split(",").map((item) => item.trim()).filter(Boolean);
      if (ids.length) parameters.agent_ids = ids;
    }

    if (action === "notify" && message.trim()) parameters.message = message.trim();

    try {
      const response = await soc.requestResponse({
        alert_id: alert.id,
        incident_id: incidentId ?? null,
        action_name: action,
        parameters,
      });

      onDone(
        response.status === "PENDING_APPROVAL"
          ? `Response #${response.id} (${readable(action)}) is waiting for approval by another analyst in Response Management.`
          : `Response #${response.id} (${readable(action)}) was requested: ${readable(response.status)}.`
      );
    } catch (err) {
      setError(errorText(err, "The response could not be requested."));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      title={`Respond to alert #${alert.id}`}
      onClose={onClose}
      footer={
        <>
          <button className="secondary-button" onClick={onClose}>Cancel</button>
          <button className="primary-button" onClick={() => void submit()} disabled={busy || !action}>
            {busy ? "Requesting..." : "Request response"}
          </button>
        </>
      }
    >
      <ErrorBanner message={error} />

      <Field label="Action">
        <select className="ui-select" value={action} onChange={(e) => setAction(e.target.value)}>
          {actions.map((item) => (
            <option key={item.name} value={item.name}>
              {readable(item.name)}{item.requires_approval ? " (needs approval)" : ""}
            </option>
          ))}
        </select>
      </Field>
      {selected && <p className="ui-muted">{selected.description}</p>}

      {action === "block_ip" && (
        <>
          <Field label="IP address to block" hint="Leave empty to use the alert's source IP.">
            <input className="ui-input" value={ip} onChange={(e) => setIp(e.target.value)} placeholder="203.0.113.7" />
          </Field>
          <Field label="Wazuh agent IDs" hint="Comma-separated, e.g. 001,002. Leave empty to use the agent that reported the alert.">
            <input className="ui-input" value={agents} onChange={(e) => setAgents(e.target.value)} placeholder="001" />
          </Field>
          <p className="ui-muted">
            Blocking always needs a second analyst's approval. SEER refuses protected,
            loopback and its own addresses.
          </p>
        </>
      )}

      {action === "notify" && (
        <Field label="Message (optional)" hint="Sent to your notification webhook. Defaults to an alert summary.">
          <textarea className="ui-textarea" value={message} onChange={(e) => setMessage(e.target.value)} />
        </Field>
      )}
    </Modal>
  );
}

// ---------------------------------------------------------
// Create an incident (optionally from alerts)
// ---------------------------------------------------------

const PRIORITIES = ["LOW", "MEDIUM", "HIGH", "CRITICAL"];

export function CreateIncidentModal({
  alerts = [],
  onClose,
  onCreated,
}: {
  alerts?: Alert[];
  onClose: () => void;
  onCreated: (incidentId: number) => void;
}) {
  const first = alerts[0];
  const topSeverity = Math.max(1, ...alerts.map((item) => item.severity));

  const [title, setTitle] = useState(first ? first.title : "");
  const [description, setDescription] = useState(
    first ? `Created from alert${alerts.length > 1 ? "s" : ""} ${alerts.map((a) => `#${a.id}`).join(", ")}.` : ""
  );
  const [severity, setSeverity] = useState(Math.min(10, topSeverity * 2));
  const [priority, setPriority] = useState(
    topSeverity >= 5 ? "CRITICAL" : topSeverity >= 4 ? "HIGH" : topSeverity >= 3 ? "MEDIUM" : "LOW"
  );
  const [alertIds, setAlertIds] = useState(alerts.map((item) => item.id).join(", "));
  const [assignee, setAssignee] = useState<string>("");
  const [users, setUsers] = useState<UserSummary[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    soc.assignableUsers().then(setUsers).catch(() => setUsers([]));
  }, []);

  async function submit() {
    setBusy(true);
    setError("");

    try {
      const ids = alertIds
        .split(/[,\s]+/)
        .map((item) => Number(item.replace("#", "")))
        .filter((item) => Number.isInteger(item) && item > 0);

      const incident = await soc.createIncident({
        title,
        description,
        severity,
        priority,
        alert_ids: ids,
        assigned_to: assignee ? Number(assignee) : null,
      });
      onCreated(incident.id);
    } catch (err) {
      setError(errorText(err, "The incident could not be created."));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      title="New incident"
      onClose={onClose}
      footer={
        <>
          <button className="secondary-button" onClick={onClose}>Cancel</button>
          <button className="primary-button" onClick={() => void submit()} disabled={busy || title.trim().length < 3}>
            {busy ? "Creating..." : "Create incident"}
          </button>
        </>
      }
    >
      <ErrorBanner message={error} />
      <Field label="Title">
        <input className="ui-input" value={title} onChange={(e) => setTitle(e.target.value)} maxLength={255} />
      </Field>
      <Field label="Description">
        <textarea className="ui-textarea" value={description} onChange={(e) => setDescription(e.target.value)} />
      </Field>
      <div className="ui-grid-2">
        <Field label={`Severity: ${severity}/10`}>
          <input type="range" min={0} max={10} value={severity} onChange={(e) => setSeverity(Number(e.target.value))} />
        </Field>
        <Field label="Priority">
          <select className="ui-select" value={priority} onChange={(e) => setPriority(e.target.value)}>
            {PRIORITIES.map((item) => <option key={item}>{item}</option>)}
          </select>
        </Field>
      </div>
      <Field label="Alert IDs" hint="Comma-separated alert numbers to attach, e.g. 12, 15">
        <input className="ui-input" value={alertIds} onChange={(e) => setAlertIds(e.target.value)} />
      </Field>
      <Field label="Assign to">
        <select className="ui-select" value={assignee} onChange={(e) => setAssignee(e.target.value)}>
          <option value="">Unassigned</option>
          {users.map((user) => <option key={user.id} value={user.id}>{user.email}</option>)}
        </select>
      </Field>
    </Modal>
  );
}

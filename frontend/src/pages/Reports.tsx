import { useCallback, useEffect, useState } from "react";
import {
  AlertTriangle,
  Download,
  FileText,
  Printer,
  RefreshCw,
} from "lucide-react";

import { api, type Report, type ReportType } from "../lib/api";
import { errorText } from "../lib/format";

/**
 * Reports over a period.
 *
 * The report is rendered as an ordinary page rather than handed over as a
 * file, so it can be read on screen and printed to PDF from the browser.
 * The print rules in App.css drop the sidebar and the controls, which is
 * why there is no separate preview.
 */

const PERIODS = [
  { value: "last_24_hours", label: "Last 24 hours" },
  { value: "last_7_days", label: "Last 7 days" },
  { value: "last_30_days", label: "Last 30 days" },
  { value: "last_90_days", label: "Last 90 days" },
];

function when(value: string | null | undefined) {
  if (!value) return "—";

  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "—" : date.toLocaleString();
}

function day(value: string) {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleDateString();
}

type Row = Record<string, unknown>;

function rows(report: Report, key: string): Row[] {
  const value = (report.data as Record<string, unknown>)[key];
  return Array.isArray(value) ? (value as Row[]) : [];
}

function section(report: Report, key: string): Record<string, unknown> {
  const value = (report.data as Record<string, unknown>)[key];
  return value && typeof value === "object" ? (value as Record<string, unknown>) : {};
}

function SeverityTag({ level, label }: { level: number; label: string }) {
  return <span className={`severity-badge severity-badge-${level}`}>{label}</span>;
}

export default function ReportsPage() {
  const [types, setTypes] = useState<ReportType[]>([]);
  const [reportType, setReportType] = useState("security_summary");
  const [period, setPeriod] = useState("last_30_days");
  const [report, setReport] = useState<Report | null>(null);
  const [loading, setLoading] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    api
      .getReportTypes()
      .then(setTypes)
      .catch((err) => setError(errorText(err, "Could not list the report types.")));
  }, []);

  const load = useCallback(async () => {
    setLoading(true);
    setError("");

    try {
      setReport(await api.getReport(reportType, period));
    } catch (err) {
      setReport(null);
      setError(errorText(err, "Could not build this report."));
    } finally {
      setLoading(false);
    }
  }, [reportType, period]);

  useEffect(() => {
    load();
  }, [load]);

  async function exportCsv() {
    setExporting(true);
    setError("");

    try {
      const { blob, name } = await api.downloadReportCsv(reportType, period);
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");

      link.href = url;
      link.download = name;
      document.body.appendChild(link);
      link.click();
      link.remove();

      // Chrome keeps the object alive until the tab closes otherwise.
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(errorText(err, "Could not export this report."));
    } finally {
      setExporting(false);
    }
  }

  const chosen = types.find((item) => item.type === reportType);

  return (
    <div className="report-page">
      <div className="report-controls no-print">
        <div className="report-picker">
          {types.map((item) => (
            <button
              key={item.type}
              type="button"
              className={`report-choice ${
                item.type === reportType ? "report-choice-active" : ""
              }`}
              onClick={() => setReportType(item.type)}
            >
              <FileText size={15} />
              <span>
                <strong>{item.title}</strong>
                <small>{item.audience}</small>
              </span>
            </button>
          ))}
        </div>

        <div className="report-actions">
          <select
            className="report-period"
            value={period}
            onChange={(event) => setPeriod(event.target.value)}
            aria-label="Period covered"
          >
            {PERIODS.map((item) => (
              <option key={item.value} value={item.value}>
                {item.label}
              </option>
            ))}
          </select>

          <button type="button" className="secondary-button" onClick={load} disabled={loading}>
            <RefreshCw size={14} />
            {loading ? "Building…" : "Refresh"}
          </button>

          <button
            type="button"
            className="secondary-button"
            onClick={exportCsv}
            disabled={exporting || !report}
          >
            <Download size={14} />
            {exporting ? "Exporting…" : "Export CSV"}
          </button>

          <button
            type="button"
            className="primary-button"
            onClick={() => window.print()}
            disabled={!report}
          >
            <Printer size={14} />
            Save as PDF
          </button>
        </div>
      </div>

      {chosen && <p className="report-blurb no-print">{chosen.description}</p>}

      {error && (
        <div className="report-error">
          <AlertTriangle size={15} />
          <span>{error}</span>
        </div>
      )}

      {!report && !error && <div className="panel report-waiting">Building the report…</div>}

      {report && (
        <article className="report-sheet">
          <header className="report-head">
            <div>
              <h2>{report.title}</h2>
              <p>{report.organization}</p>
            </div>
            <div className="report-dates">
              <span>
                {day(report.period.start)} – {day(report.period.end)}
              </span>
              <small>Produced {when(report.generated_at)} by SEER</small>
            </div>
          </header>

          {report.narrative && (
            <section className="report-narrative">
              {report.narrative.map((line, index) => (
                <p key={index}>{line}</p>
              ))}
            </section>
          )}

          {report.type === "security_summary" && <Summary report={report} />}
          {report.type === "alert_detail" && <AlertDetail report={report} />}
          {report.type === "response_record" && <ResponseRecord report={report} />}
          {report.type === "coverage" && <Coverage report={report} />}
        </article>
      )}
    </div>
  );
}

function Figures({ items }: { items: { label: string; value: unknown; note?: string }[] }) {
  return (
    <div className="report-figures">
      {items.map((item) => (
        <div key={item.label} className="report-figure">
          <strong>{String(item.value ?? "—")}</strong>
          <span>{item.label}</span>
          {item.note && <small>{item.note}</small>}
        </div>
      ))}
    </div>
  );
}

function Summary({ report }: { report: Report }) {
  const head = section(report, "headline");
  const severities = rows(report, "by_severity");
  const busiest = rows(report, "busiest_rules");
  const open = rows(report, "open_items");
  const highest = Math.max(1, ...severities.map((row) => Number(row.count) || 0));

  return (
    <>
      <Figures
        items={[
          { label: "Alerts raised", value: head.alerts },
          { label: "Needed a person", value: head.needing_attention },
          { label: "Still open", value: head.still_open },
          { label: "Incidents", value: head.incidents },
          {
            label: "Actions carried out",
            value: head.actions_taken,
            note:
              Number(head.actions_automatic) > 0
                ? `${head.actions_automatic} started automatically`
                : undefined,
          },
          {
            label: "Typical time to close",
            value:
              head.median_hours_to_close === null ||
              head.median_hours_to_close === undefined
                ? "—"
                : `${head.median_hours_to_close} h`,
          },
        ]}
      />

      <section className="report-section">
        <h3>Alerts by severity</h3>
        <div className="report-bars">
          {severities.map((row) => (
            <div key={String(row.severity)} className="report-bar-row">
              <span className="report-bar-label">{String(row.label)}</span>
              <span className="report-bar-track">
                <span
                  className={`report-bar-fill severity-fill-${row.severity}`}
                  style={{ width: `${((Number(row.count) || 0) / highest) * 100}%` }}
                />
              </span>
              <span className="report-bar-count">{String(row.count)}</span>
            </div>
          ))}
        </div>
      </section>

      {busiest.length > 0 && (
        <section className="report-section">
          <h3>What came up most</h3>
          <table className="report-table">
            <thead>
              <tr>
                <th>Detection</th>
                <th className="report-number">Times raised</th>
              </tr>
            </thead>
            <tbody>
              {busiest.map((row) => (
                <tr key={String(row.rule)}>
                  <td>{String(row.rule)}</td>
                  <td className="report-number">{String(row.count)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}

      <section className="report-section">
        <h3>Still needing attention</h3>
        {open.length === 0 ? (
          <p className="report-empty">Nothing from this period is still open.</p>
        ) : (
          <table className="report-table">
            <thead>
              <tr>
                <th>Alert</th>
                <th>Severity</th>
                <th>Status</th>
                <th>Detected</th>
              </tr>
            </thead>
            <tbody>
              {open.map((row) => (
                <tr key={String(row.id)}>
                  <td>
                    {String(row.title)}
                    {row.recommendation ? (
                      <small className="report-advice">
                        SEER suggests: {String(row.recommendation)}
                      </small>
                    ) : null}
                  </td>
                  <td>
                    <SeverityTag
                      level={Number(row.severity)}
                      label={String(row.severity_label)}
                    />
                  </td>
                  <td>{String(row.status)}</td>
                  <td>{when(row.detected_at as string)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </>
  );
}

function AlertDetail({ report }: { report: Report }) {
  const alerts = rows(report, "alerts");
  const incidents = rows(report, "incidents");

  return (
    <>
      <section className="report-section">
        <h3>Alerts ({alerts.length})</h3>
        {alerts.length === 0 ? (
          <p className="report-empty">No alerts were raised in this period.</p>
        ) : (
          <table className="report-table">
            <thead>
              <tr>
                <th>#</th>
                <th>Detected</th>
                <th>Severity</th>
                <th>Alert</th>
                <th>Detection</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {alerts.map((row) => (
                <tr key={String(row.id)}>
                  <td>{String(row.id)}</td>
                  <td>{when(row.detected_at as string)}</td>
                  <td>
                    <SeverityTag
                      level={Number(row.severity)}
                      label={String(row.severity_label)}
                    />
                  </td>
                  <td>{String(row.title)}</td>
                  <td>{String(row.rule)}</td>
                  <td>{String(row.status)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      <section className="report-section">
        <h3>Incidents ({incidents.length})</h3>
        {incidents.length === 0 ? (
          <p className="report-empty">No incidents were opened in this period.</p>
        ) : (
          <table className="report-table">
            <thead>
              <tr>
                <th>#</th>
                <th>Opened</th>
                <th>Severity</th>
                <th>Incident</th>
                <th>Owner</th>
                <th>Status</th>
                <th className="report-number">Hours to resolve</th>
              </tr>
            </thead>
            <tbody>
              {incidents.map((row) => (
                <tr key={String(row.id)}>
                  <td>{String(row.id)}</td>
                  <td>{when(row.created_at as string)}</td>
                  <td>
                    <SeverityTag
                      level={Number(row.severity)}
                      label={String(row.severity_label)}
                    />
                  </td>
                  <td>{String(row.title)}</td>
                  <td>{row.assigned_to ? String(row.assigned_to) : "Unassigned"}</td>
                  <td>{String(row.status)}</td>
                  <td className="report-number">
                    {row.hours_to_resolve === null || row.hours_to_resolve === undefined
                      ? "—"
                      : String(row.hours_to_resolve)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </>
  );
}

function ResponseRecord({ report }: { report: Report }) {
  const actions = rows(report, "actions");
  const runs = rows(report, "playbook_runs");
  const totals = section(report, "totals");

  return (
    <>
      <Figures
        items={[
          { label: "Actions requested", value: actions.length },
          { label: "Succeeded", value: totals.SUCCEEDED ?? 0 },
          { label: "Rejected", value: totals.REJECTED ?? 0 },
          { label: "Failed", value: totals.FAILED ?? 0 },
          { label: "Awaiting approval", value: totals.PENDING_APPROVAL ?? 0 },
          { label: "Playbook runs", value: runs.length },
        ]}
      />

      <section className="report-section">
        <h3>Every action taken</h3>
        {actions.length === 0 ? (
          <p className="report-empty">SEER took no response actions in this period.</p>
        ) : (
          <table className="report-table">
            <thead>
              <tr>
                <th>#</th>
                <th>Requested</th>
                <th>Action</th>
                <th>Started by</th>
                <th>Approved by</th>
                <th>Outcome</th>
              </tr>
            </thead>
            <tbody>
              {actions.map((row) => (
                <tr key={String(row.id)}>
                  <td>{String(row.id)}</td>
                  <td>{when(row.requested_at as string)}</td>
                  <td>{String(row.action)}</td>
                  <td>{String(row.started_by)}</td>
                  <td>{row.approved_by ? String(row.approved_by) : "—"}</td>
                  <td>
                    {String(row.status)}
                    {row.error ? (
                      <small className="report-advice">{String(row.error)}</small>
                    ) : null}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      {runs.length > 0 && (
        <section className="report-section">
          <h3>Playbook runs</h3>
          <table className="report-table">
            <thead>
              <tr>
                <th>#</th>
                <th>Started</th>
                <th>Against</th>
                <th className="report-number">Steps</th>
                <th>Status</th>
                <th>Outcome</th>
              </tr>
            </thead>
            <tbody>
              {runs.map((row) => (
                <tr key={String(row.id)}>
                  <td>{String(row.id)}</td>
                  <td>{when(row.started_at as string)}</td>
                  <td>{row.subject ? String(row.subject) : "—"}</td>
                  <td className="report-number">{String(row.steps)}</td>
                  <td>{String(row.status)}</td>
                  <td>{row.outcome ? String(row.outcome) : "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}
    </>
  );
}

function Coverage({ report }: { report: Report }) {
  const sources = rows(report, "sources");
  const totals = section(report, "totals");
  const silent = (report.data as { silent?: string[] }).silent ?? [];

  return (
    <>
      <Figures
        items={[
          { label: "Registered", value: totals.registered },
          { label: "Reporting", value: totals.reporting },
          { label: "Silent", value: totals.silent, note: "No logs for 24 hours" },
          { label: "Events received", value: totals.events_in_period },
        ]}
      />

      {silent.length > 0 && (
        <div className="report-warning">
          <AlertTriangle size={15} />
          <span>
            SEER is not seeing anything from {silent.join(", ")}. Until that is fixed,
            nothing on {silent.length === 1 ? "that machine" : "those machines"} is being
            monitored.
          </span>
        </div>
      )}

      <section className="report-section">
        <h3>What SEER is watching</h3>
        {sources.length === 0 ? (
          <p className="report-empty">
            Nothing is connected yet, so SEER has nothing to watch.
          </p>
        ) : (
          <table className="report-table">
            <thead>
              <tr>
                <th>Name</th>
                <th>Product</th>
                <th>Machine</th>
                <th>State</th>
                <th>Last seen</th>
                <th className="report-number">Events in period</th>
              </tr>
            </thead>
            <tbody>
              {sources.map((row) => (
                <tr key={String(row.id)}>
                  <td>{String(row.name)}</td>
                  <td>{String(row.product)}</td>
                  <td>{row.hostname ? String(row.hostname) : "—"}</td>
                  <td>
                    <span
                      className={`ui-badge ${
                        row.state === "Silent" ? "ui-badge-warn" : "ui-badge-good"
                      }`}
                    >
                      {String(row.state)}
                    </span>
                  </td>
                  <td>{when(row.last_seen as string)}</td>
                  <td className="report-number">{String(row.events_in_period)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </>
  );
}

import { useEffect, useMemo, useState } from "react";
import {
  AlertCircle,
  AlertTriangle,
  ArrowLeft,
  Check,
  CheckCircle2,
  Copy,
  Globe,
  KeyRound,
  Loader2,
  Mail,
  Monitor,
  Plug,
  Plus,
  RefreshCw,
  Server,
  ShieldHalf,
  Swords,
} from "lucide-react";

import {
  api,
  type CreatedDataSource,
  type DataSource,
  type Product,
  type SecurityEvent,
  type SourceStatus,
} from "../lib/api";
import {
  CATEGORIES,
  GUIDES,
  connectionTestFor,
  type GuideContext,
} from "./deviceGuides";

const CATEGORY_ICONS: Record<string, typeof Server> = {
  endpoints: Monitor,
  network: ShieldHalf,
  web: Globe,
  email: Mail,
  security_tools: Server,
  applications: Plug,
};

const NAME_HINTS: Record<string, string> = {
  endpoints: "e.g. web-01 or Finance laptop 12",
  network: "e.g. HQ FortiGate",
  web: "e.g. Company website",
  email: "e.g. Company mailboxes",
  security_tools: "e.g. Wazuh manager",
  applications: "e.g. Billing portal",
};

const HOST_LABELS: Record<string, string> = {
  endpoints: "Hostname or IP address",
  network: "Firewall IP address",
  web: "Website address (domain or IP)",
  email: "Tenant / mail domain",
  security_tools: "Manager hostname or IP",
  applications: "Application hostname",
};

// ---------------------------------------------------------
// Helpers
// ---------------------------------------------------------

/**
 * Statuses come only from what the backend has received:
 *  - registered: nothing has ever arrived with this device's key
 *  - reachable:  the device ran the connection test, but sent no logs yet
 *  - reporting:  real logs arrived in the last 24 hours
 *  - silent:     logs arrived before, but none in the last 24 hours
 */
type DeviceState = "disconnected" | "registered" | "reachable" | "reporting" | "silent";

function deviceState(device: DataSource): DeviceState {
  if (!device.key_active) return "disconnected";

  if (!device.events_received) {
    return device.last_test_at ? "reachable" : "registered";
  }

  const age = Date.now() - new Date(device.last_event_at ?? 0).getTime();
  return age < 24 * 3600 * 1000 ? "reporting" : "silent";
}

const STATE_LABELS: Record<DeviceState, string> = {
  disconnected: "Disconnected",
  registered: "Not connected yet",
  reachable: "Reachable, no logs yet",
  reporting: "Reporting",
  silent: "Silent > 24 h",
};

function timeAgo(value: string | null) {
  if (!value) return "Never";
  const seconds = Math.max(0, (Date.now() - new Date(value).getTime()) / 1000);
  if (seconds < 60) return "Just now";
  if (seconds < 3600) return `${Math.floor(seconds / 60)} min ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)} h ago`;
  return `${Math.floor(seconds / 86400)} d ago`;
}

function guideContext(
  seerAddress: string,
  device: DataSource,
  key: string,
  answers: Record<string, string>
): GuideContext {
  let url: URL;

  try {
    url = new URL(seerAddress);
  } catch {
    url = new URL(window.location.origin);
  }

  const tls = url.protocol === "https:";

  return {
    key,
    origin: url.origin,
    host: url.hostname,
    port: url.port || (tls ? "443" : "80"),
    tls,
    path: device.ingest_path,
    deviceName: device.name,
    deviceHost: device.hostname || "<device-address>",
    answers,
  };
}

function CopyButton({ text, inline = false }: { text: string; inline?: boolean }) {
  const [copied, setCopied] = useState(false);

  return (
    <button
      className={`secondary-button ds-copy ${inline ? "ds-copy-inline" : ""}`}
      onClick={async () => {
        await navigator.clipboard.writeText(text);
        setCopied(true);
        setTimeout(() => setCopied(false), 1500);
      }}
    >
      {copied ? <Check size={14} /> : <Copy size={14} />}
      {copied ? "Copied" : "Copy"}
    </button>
  );
}

function CodeBlock({ code }: { code: string }) {
  return (
    <div className="ds-code-wrap">
      <pre className="ds-code">{code}</pre>
      <CopyButton text={code} />
    </div>
  );
}

// ---------------------------------------------------------
// Page
// ---------------------------------------------------------

type View =
  | { kind: "list" }
  | { kind: "wizard"; step: 1 | 2 | 3 | 4 | 5 };

export default function DataSourcesPage({
  isAdmin,
  onOpenAlerts,
}: {
  isAdmin: boolean;
  onOpenAlerts: () => void;
}) {
  const [devices, setDevices] = useState<DataSource[]>([]);
  const [products, setProducts] = useState<Product[]>([]);
  const [volume, setVolume] = useState<SourceStatus[]>([]);
  const [view, setView] = useState<View>({ kind: "list" });
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  // Wizard state
  const [category, setCategory] = useState("");
  const [productId, setProductId] = useState("");
  const [name, setName] = useState("");
  const [hostname, setHostname] = useState("");
  const [location, setLocation] = useState("");
  const [device, setDevice] = useState<DataSource | null>(null);
  const [apiKey, setApiKey] = useState("");
  const [seerAddress, setSeerAddress] = useState(window.location.origin);
  const [busy, setBusy] = useState(false);
  const [portScanRule, setPortScanRule] = useState<boolean | null>(null);
  // Answers to the guide's setup questions, e.g. whether Sysmon exists.
  const [answers, setAnswers] = useState<Record<string, string>>({});

  // Key shown after a rotation from the list
  const [rotated, setRotated] = useState<CreatedDataSource | null>(null);

  async function refresh() {
    setLoading(true);
    setError("");

    try {
      const [deviceRows, productRows, volumeRows] = await Promise.all([
        api.getDataSources(),
        api.getProducts(),
        api.getSourceStatus(),
      ]);
      setDevices(deviceRows);
      setProducts(productRows);
      setVolume(volumeRows);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to load devices.");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void refresh();
  }, []);

  // Verification reads only what the backend has received from this
  // device, refreshed every 5 seconds.
  const [received, setReceived] = useState<SecurityEvent[]>([]);
  const deviceId = device?.id;

  useEffect(() => {
    if (view.kind !== "wizard" || view.step !== 5 || deviceId === undefined) return;

    let cancelled = false;

    async function check() {
      try {
        const [fresh, events] = await Promise.all([
          api.getDataSource(deviceId as number),
          api.getDataSourceEvents(deviceId as number, 5),
        ]);
        if (!cancelled) {
          setDevice(fresh);
          setReceived(events);
        }
      } catch {
        // Keep polling; a transient error should not end verification.
      }
    }

    void check();
    const timer = setInterval(() => void check(), 5000);

    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [view, deviceId]);

  // Check whether port-scan detection is on, for firewall tests.
  useEffect(() => {
    if (view.kind !== "wizard" || view.step !== 5) return;

    api
      .getDetectionRules()
      .then((rules) =>
        setPortScanRule(rules.some((rule) => rule.rule_type === "port_scan" && rule.is_enabled))
      )
      .catch(() => setPortScanRule(null));
  }, [view]);

  function startWizard() {
    setAnswers({});
    setCategory("");
    setProductId("");
    setName("");
    setHostname("");
    setLocation("");
    setDevice(null);
    setApiKey("");
    setError("");
    setView({ kind: "wizard", step: 1 });
  }

  function openGuide(existing: DataSource, key = "") {
    setAnswers({});
    setDevice(existing);
    setApiKey(key);
    setCategory(existing.category);
    setProductId(existing.product);
    setError("");
    setView({ kind: "wizard", step: 4 });
  }

  function openVerify(existing: DataSource) {
    openGuide(existing);
    setView({ kind: "wizard", step: 5 });
  }

  async function connectDevice() {
    setBusy(true);
    setError("");

    try {
      const created = await api.addDataSource({
        product: productId,
        name,
        hostname: hostname || undefined,
        location: location || undefined,
      });
      setDevice(created);
      setApiKey(created.api_key);
      setView({ kind: "wizard", step: 4 });
      void refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to connect the device.");
    } finally {
      setBusy(false);
    }
  }

  async function rotateKey(target: DataSource) {
    if (
      !window.confirm(
        `Create a new key for "${target.name}"? The current key stops working immediately, ` +
          "so update the device's configuration right after."
      )
    ) {
      return;
    }

    try {
      setRotated(await api.rotateDataSourceKey(target.id));
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to rotate the key.");
    }
  }

  async function revoke(target: DataSource) {
    if (
      !window.confirm(
        `Disconnect "${target.name}"? SEER keeps its history but stops accepting its logs.`
      )
    ) {
      return;
    }

    try {
      await api.revokeDataSource(target.id);
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to disconnect the device.");
    }
  }

  async function enablePortScanDetection() {
    try {
      await api.createDetectionRule({
        name: "Port scan",
        rule_type: "port_scan",
        threshold: 15,
        window_minutes: 5,
        severity: 4,
      });
      setPortScanRule(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to create the rule.");
    }
  }

  const counts = useMemo(() => {
    const states = devices.map(deviceState);
    return {
      reporting: states.filter((s) => s === "reporting").length,
      pending: states.filter((s) => s === "registered" || s === "reachable").length,
      silent: states.filter((s) => s === "silent").length,
      total: states.filter((s) => s !== "disconnected").length,
    };
  }, [devices]);

  const errorBanner = error && (
    <div className="error-banner">
      <AlertCircle size={17} />
      {error}
    </div>
  );

  // -------------------------------------------------------
  // Device list
  // -------------------------------------------------------

  if (view.kind === "list") {
    return (
      <div className="ds-page">
        {errorBanner}

        <section className="metric-grid">
          <Metric icon={<CheckCircle2 size={19} />} label="Reporting" value={counts.reporting} note="Real logs received in the last 24 hours" />
          <Metric icon={<Loader2 size={19} />} label="Not sending logs yet" value={counts.pending} note="Registered, but SEER has received no logs" accent="warning" />
          <Metric icon={<AlertTriangle size={19} />} label="Silent" value={counts.silent} note="Sent logs before, none for 24 hours" accent="danger" />
          <Metric icon={<Plug size={19} />} label="Registered" value={counts.total} note="Devices and tools added to SEER" />
        </section>

        {rotated && (
          <section className="panel ds-panel ds-notice">
            <KeyRound size={18} />
            <div>
              <strong>New key for {rotated.name}</strong>
              <span>
                Shown only once. Replace the old key in the device's configuration now; the
                old key no longer works.
              </span>
              <div className="ds-key-row">
                <code className="ds-key">{rotated.api_key}</code>
                <CopyButton text={rotated.api_key} inline />
                <button className="text-button" onClick={() => setRotated(null)}>
                  Done
                </button>
              </div>
            </div>
          </section>
        )}

        <section className="panel ds-panel">
          <div className="panel-heading">
            <div>
              <h3>Monitored devices & tools</h3>
              <p>Everything your organization has connected to SEER, and whether it is reporting.</p>
            </div>
            <div className="ds-actions">
              <button className="secondary-button" onClick={() => void refresh()} disabled={loading}>
                <RefreshCw size={15} className={loading ? "spin" : ""} />
                Refresh
              </button>
              {isAdmin && (
                <button className="primary-button" onClick={startWizard}>
                  <Plus size={15} />
                  Add device or tool
                </button>
              )}
            </div>
          </div>

          {devices.length === 0 ? (
            <div className="empty-state ds-empty">
              <Plug size={30} />
              <strong>Nothing connected yet</strong>
              <span>
                Connect your servers, computers, firewalls, websites or email so SEER can
                monitor them.
              </span>
              {isAdmin ? (
                <button className="primary-button" onClick={startWizard}>
                  <Plus size={15} />
                  Connect your first device
                </button>
              ) : (
                <span>Ask an organization admin to connect devices.</span>
              )}
            </div>
          ) : (
            <div className="table-scroll">
              <table className="alert-table">
                <thead>
                  <tr>
                    <th>Device / tool</th>
                    <th>Type</th>
                    <th>Status</th>
                    <th>Events</th>
                    <th>Last log</th>
                    <th>Latest event</th>
                  </tr>
                </thead>
                <tbody>
                  {devices.map((item) => {
                    const state = deviceState(item);

                    return (
                      <tr key={item.id}>
                        <td className="alert-title-cell">
                          <strong>{item.name}</strong>
                          <span>
                            {[item.hostname, item.location].filter(Boolean).join(" · ") ||
                              `Key ${item.key_prefix}`}
                          </span>
                          <div className="ds-row-actions">
                            <button className="text-button" onClick={() => openVerify(item)}>
                              Check connection
                            </button>
                            <button className="text-button" onClick={() => openGuide(item)}>
                              Setup guide
                            </button>
                            {isAdmin && item.key_active && (
                              <>
                                <button className="text-button" onClick={() => void rotateKey(item)}>
                                  New key
                                </button>
                                <button className="text-button ds-danger" onClick={() => void revoke(item)}>
                                  Disconnect
                                </button>
                              </>
                            )}
                          </div>
                        </td>
                        <td>{item.product_label}</td>
                        <td>
                          <span className={`ds-badge ds-badge-${state}`}>{STATE_LABELS[state]}</span>
                        </td>
                        <td>{item.events_received.toLocaleString()}</td>
                        <td className="date-cell">
                          {timeAgo(item.last_event_at)}
                          {item.last_seen_ip && <div>from {item.last_seen_ip}</div>}
                        </td>
                        <td>
                          <div className="ds-summary-cell" title={item.last_event_summary ?? ""}>
                            {item.last_event_summary || "—"}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>

        {volume.length > 0 && (
          <section className="panel ds-panel">
            <div className="panel-heading">
              <div>
                <h3>Log volume by source</h3>
                <p>Everything SEER has received, grouped by log type.</p>
              </div>
            </div>
            <div className="table-scroll">
              <table className="alert-table">
                <thead>
                  <tr>
                    <th>Log type</th>
                    <th>Events (24 h)</th>
                    <th>Total events</th>
                    <th>Last event</th>
                  </tr>
                </thead>
                <tbody>
                  {volume.map((row) => (
                    <tr key={row.source}>
                      <td className="alert-title-cell"><strong>{row.source}</strong></td>
                      <td>{row.events_24h.toLocaleString()}</td>
                      <td>{row.total_events.toLocaleString()}</td>
                      <td className="date-cell">{timeAgo(row.last_event_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        )}
      </div>
    );
  }

  // -------------------------------------------------------
  // Wizard
  // -------------------------------------------------------

  const step = view.step;
  const product = products.find((item) => item.id === productId);
  const guide = GUIDES[productId];
  const categoryInfo = CATEGORIES.find((item) => item.id === category);
  const ctx = device
    ? guideContext(seerAddress, device, apiKey || "YOUR_DEVICE_KEY", answers)
    : null;
  const unanswered = (guide?.questions ?? []).filter((question) => !answers[question.id]);
  const goTo = (next: 1 | 2 | 3 | 4 | 5) => setView({ kind: "wizard", step: next });
  const stepTitles = ["What to monitor", "Product", "Details", "Install", "Verify & test"];

  return (
    <div className="ds-page">
      {errorBanner}

      <section className="panel ds-panel">
        <div className="panel-heading">
          <div>
            <h3>{device ? `Connect ${device.name}` : "Add a device or tool"}</h3>
            <p>
              {device
                ? `${device.product_label}${device.hostname ? ` · ${device.hostname}` : ""}`
                : "SEER guides you through connecting it, then confirms it is working."}
            </p>
          </div>
          <button
            className="secondary-button"
            onClick={() => {
              setView({ kind: "list" });
              void refresh();
            }}
          >
            <ArrowLeft size={15} />
            Back to devices
          </button>
        </div>

        <ol className="ds-stepper">
          {stepTitles.map((title, index) => (
            <li
              key={title}
              className={
                index + 1 === step ? "ds-stepper-active" : index + 1 < step ? "ds-stepper-done" : ""
              }
            >
              <span>{index + 1 < step ? <Check size={12} /> : index + 1}</span>
              {title}
            </li>
          ))}
        </ol>
      </section>

      {step === 1 && (
        <section className="panel ds-panel">
          <h3 className="ds-section-title">What do you want SEER to monitor?</h3>
          <div className="ds-grid">
            {CATEGORIES.map((item) => {
              const Icon = CATEGORY_ICONS[item.id] ?? Plug;

              return (
                <button
                  key={item.id}
                  className="ds-card"
                  onClick={() => {
                    setCategory(item.id);
                    setProductId("");
                    goTo(2);
                  }}
                >
                  <div className="metric-icon"><Icon size={18} /></div>
                  <strong>{item.title}</strong>
                  <span>{item.description}</span>
                </button>
              );
            })}
          </div>
        </section>
      )}

      {step === 2 && (
        <section className="panel ds-panel">
          <h3 className="ds-section-title">Which {categoryInfo?.title.toLowerCase()}?</h3>
          <div className="ds-grid">
            {products
              .filter((item) => item.category === category)
              .map((item) => (
                <button
                  key={item.id}
                  className="ds-card"
                  onClick={() => {
                    setProductId(item.id);
                    goTo(3);
                  }}
                >
                  <strong>{item.label}</strong>
                  <span>{GUIDES[item.id]?.summary}</span>
                </button>
              ))}
          </div>
          <p className="ds-muted ds-footnote">
            Don't see yours? Firewalls that send key=value syslog work with "Other firewall",
            and any system that can send JSON works with "Custom application".
          </p>
          <button className="text-button" onClick={() => goTo(1)}>← Choose another category</button>
        </section>
      )}

      {step === 3 && product && (
        <section className="panel ds-panel">
          <h3 className="ds-section-title">Tell SEER about this {product.label}</h3>
          <p className="ds-muted">{guide?.summary}</p>

          <div className="ds-form">
            <label className="ds-label">
              Name *
              <input
                className="ds-input"
                value={name}
                onChange={(event) => setName(event.target.value)}
                placeholder={NAME_HINTS[category]}
                maxLength={100}
              />
            </label>
            <label className="ds-label">
              {HOST_LABELS[category] ?? "Hostname or IP"}
              <input
                className="ds-input"
                value={hostname}
                onChange={(event) => setHostname(event.target.value)}
                placeholder="Optional, used in the instructions and alerts"
                maxLength={255}
              />
            </label>
            <label className="ds-label">
              Location / owner
              <input
                className="ds-input"
                value={location}
                onChange={(event) => setLocation(event.target.value)}
                placeholder="Optional, e.g. Lagos office · IT team"
                maxLength={255}
              />
            </label>
          </div>

          <div className="ds-actions">
            <button className="text-button" onClick={() => goTo(2)}>← Back</button>
            <button
              className="primary-button"
              disabled={!name.trim() || busy}
              onClick={() => void connectDevice()}
            >
              <KeyRound size={15} />
              {busy ? "Connecting..." : "Connect and create its key"}
            </button>
          </div>
        </section>
      )}

      {step === 4 && device && ctx && guide && (
        <section className="panel ds-panel ds-setup">
          <div className="ds-step">
            <div className="ds-step-number"><KeyRound size={13} /></div>
            <div className="ds-step-body">
              <h4>This device's key</h4>
              {apiKey ? (
                <>
                  <p>
                    Shown only once and already filled into the instructions below. Each
                    device has its own key, so you can disconnect one without affecting others.
                  </p>
                  <div className="ds-key-row">
                    <code className="ds-key">{apiKey}</code>
                    <CopyButton text={apiKey} inline />
                  </div>
                </>
              ) : (
                <p>
                  The key ({device.key_prefix}…) was shown when the device was connected. If you
                  no longer have it, use "New key" in the device list.
                </p>
              )}
            </div>
          </div>

          <div className="ds-step">
            <div className="ds-step-number"><Globe size={13} /></div>
            <div className="ds-step-body">
              <h4>SEER's address</h4>
              <p>
                The address this device uses to reach SEER, e.g. https://seer.yourcompany.com
                or https://seer.home.arpa (your Caddy address). Not 127.0.0.1 unless the device
                is the SEER server itself.
              </p>
              <input
                className="ds-input ds-wide"
                value={seerAddress}
                onChange={(event) => setSeerAddress(event.target.value)}
              />
            </div>
          </div>

          {(guide.questions ?? []).map((question) => (
            <div className="ds-step" key={question.id}>
              <div className="ds-step-number">?</div>
              <div className="ds-step-body">
                <h4>{question.question}</h4>
                <div className="ds-choices">
                  {question.options.map((option) => (
                    <button
                      key={option.value}
                      className={`ds-choice ${answers[question.id] === option.value ? "ds-choice-active" : ""}`}
                      onClick={() => setAnswers((current) => ({ ...current, [question.id]: option.value }))}
                    >
                      {option.label}
                    </button>
                  ))}
                </div>
              </div>
            </div>
          ))}

          {unanswered.length > 0 ? (
            <p className="ds-muted ds-footnote">Answer the question above to see the setup steps.</p>
          ) : (
            <>
              {guide.steps(ctx).map((item, index) => (
                <div className="ds-step" key={item.title}>
                  <div className="ds-step-number">{index + 1}</div>
                  <div className="ds-step-body">
                    <h4>{item.title}</h4>
                    <p>{item.text}</p>
                    {item.code && <CodeBlock code={item.code} />}
                  </div>
                </div>
              ))}

              {!Object.values(answers).includes("unsure") && (
                <div className="ds-actions ds-end">
                  <button className="primary-button" onClick={() => goTo(5)}>
                    I've done this: verify the connection
                  </button>
                </div>
              )}
            </>
          )}
        </section>
      )}

      {step === 5 && device && ctx && guide && (
        <>
          <section className="panel ds-panel">
            <h3 className="ds-section-title">Verification (checked by SEER's backend)</h3>
            <p className="ds-muted">
              A device is only marked connected when SEER has received real logs signed with
              its own key. Clicking a button is never enough.
            </p>

            <ol className="ds-checks">
              <li className={device.last_test_at || device.events_received > 0 ? "ds-check-ok" : ""}>
                {device.last_test_at || device.events_received > 0 ? <CheckCircle2 size={16} /> : <Loader2 size={16} className="spin" />}
                <div>
                  <strong>1. The device can reach SEER with its key</strong>
                  <span>
                    {device.last_test_at
                      ? `Confirmed ${timeAgo(device.last_test_at)}${device.last_test_ip ? ` from ${device.last_test_ip}` : ""}`
                      : device.events_received > 0
                        ? "Confirmed by the logs it has sent"
                        : "Run the connection test below on the device."}
                  </span>
                </div>
              </li>
              <li className={device.events_received > 0 ? "ds-check-ok" : ""}>
                {device.events_received > 0 ? <CheckCircle2 size={16} /> : <Loader2 size={16} className="spin" />}
                <div>
                  <strong>2. Real logs have arrived</strong>
                  <span>
                    {device.events_received > 0
                      ? `${device.events_received.toLocaleString()} events · last ${timeAgo(device.last_event_at)}${device.last_seen_ip ? ` from ${device.last_seen_ip}` : ""}`
                      : "Waiting. SEER checks every 5 seconds."}
                  </span>
                </div>
              </li>
            </ol>

            {device.events_received > 0 ? (
              <div className="ds-result">
                <CheckCircle2 size={20} />
                <div>
                  <strong>{device.name} is connected and verified</strong>
                  <span>The events below were stored by SEER's backend as proof.</span>
                </div>
              </div>
            ) : (
              <div className="ds-waiting">
                <Loader2 size={20} className="spin" />
                <div>
                  <strong>Not connected yet</strong>
                  <ul>
                    <li>Run the connection test below. It proves the address, certificate and key work.</li>
                    <li>Is the shipper running? (Linux: <code>sudo journalctl -u fluent-bit -n 20</code>, Windows: <code>Get-Service fluent-bit</code>)</li>
                    <li>A 401 means the key is wrong, a 403 means the key belongs to another log type, a certificate error means "Trust SEER's certificate" was missed.</li>
                  </ul>
                </div>
              </div>
            )}

            {(() => {
              const test = connectionTestFor(device.product, ctx);

              return (
                <div className="ds-test">
                  <h4>Connection test</h4>
                  <p>{test.where} It sends no logs; it only proves the device can reach SEER with this key.</p>
                  <CodeBlock code={test.code} />
                </div>
              );
            })()}

            {received.length > 0 && (
              <div className="table-scroll">
                <table className="alert-table">
                  <thead>
                    <tr>
                      <th>Time</th>
                      <th>Type</th>
                      <th>Details</th>
                    </tr>
                  </thead>
                  <tbody>
                    {received.map((item) => (
                      <tr key={item.id}>
                        <td className="date-cell">{new Date(item.timestamp).toLocaleString()}</td>
                        <td>{item.event_type}</td>
                        <td>
                          <div className="ds-summary-cell" title={item.message ?? ""}>
                            {item.message || "—"}
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          <section className="panel ds-panel">
            <div className="panel-heading">
              <div>
                <h3 className="ds-title-with-icon"><Swords size={15} /> Test with a real attack</h3>
                <p>
                  Run this against your own device to prove SEER detects it. Only test systems
                  your organization owns.
                </p>
              </div>
            </div>

            {(() => {
              const test = guide.realTest(ctx);

              return (
                <div className="ds-test">
                  <h4>{test.title}</h4>
                  <p>{test.where}</p>
                  {test.code && <CodeBlock code={test.code} />}
                  {test.steps && (
                    <ol>{test.steps.map((item) => <li key={item}>{item}</li>)}</ol>
                  )}
                  <div className="ds-expect">
                    <strong>What SEER should show</strong>
                    <span>{test.expect}</span>
                  </div>

                  {test.needsPortScanRule && portScanRule === false && (
                    <div className="ds-expect ds-expect-warning">
                      <strong>Port-scan detection is off</strong>
                      <span>Turn it on so SEER alerts when one IP probes 15+ ports within 5 minutes.</span>
                      {isAdmin && (
                        <button className="primary-button" onClick={() => void enablePortScanDetection()}>
                          Turn on port-scan detection
                        </button>
                      )}
                    </div>
                  )}
                  {test.needsPortScanRule && portScanRule === true && (
                    <p className="ds-ok"><Check size={14} /> Port-scan detection is on.</p>
                  )}

                  <div className="ds-actions">
                    <button className="primary-button" onClick={onOpenAlerts}>
                      Open Alerts
                    </button>
                    <button
                      className="secondary-button"
                      onClick={() => {
                        setView({ kind: "list" });
                        void refresh();
                      }}
                    >
                      Done
                    </button>
                  </div>
                </div>
              );
            })()}
          </section>
        </>
      )}
    </div>
  );
}

function Metric({
  icon,
  label,
  value,
  note,
  accent = "",
}: {
  icon: React.ReactNode;
  label: string;
  value: number;
  note: string;
  accent?: string;
}) {
  return (
    <div className="metric-card">
      <div className={`metric-icon ${accent}`}>{icon}</div>
      <p>{label}</p>
      <strong>{value}</strong>
      <span>{note}</span>
    </div>
  );
}

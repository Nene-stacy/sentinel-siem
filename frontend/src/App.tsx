
import { useMemo, useState, type FormEvent } from "react";
import {
  Activity,
  AlertCircle,
  AlertTriangle,
  BarChart3,
  Bell,
  CheckCircle2,
  ChevronDown,
  Clock3,
  FileSearch,
  LayoutDashboard,
  LogOut,
  Menu,
  RefreshCw,
  Search,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Users,
  Workflow,
  X,
  Network,
} from "lucide-react";

import {
  api,
  setAccessToken,
  type Alert,
  type User,
} from "./lib/api";

import "./App.css";

type Page =
  | "Overview"
  | "Events"
  | "Alerts"
  | "Incidents"
  | "Investigations"
  | "Response Management"
  | "Response Policies"
  | "Integrations"
  | "Users & Organizations"
  | "Settings";

const navigation = [
  {
    heading: "MONITOR",
    items: [
      { name: "Overview", icon: LayoutDashboard },
      { name: "Events", icon: Activity },
      { name: "Alerts", icon: Bell },
      { name: "Incidents", icon: ShieldAlert },
    ],
  },
  {
    heading: "INVESTIGATE",
    items: [
      { name: "Investigations", icon: FileSearch },
      { name: "Response Management", icon: Workflow },
      { name: "Response Policies", icon: ShieldCheck },
    ],
  },
  {
    heading: "ADMINISTRATION",
    items: [
      { name: "Integrations", icon: Network },
      { name: "Users & Organizations", icon: Users },
      { name: "Settings", icon: Settings },
    ],
  },
];

const pageDescriptions: Record<Page, string> = {
  Overview: "Monitor your organization's security posture.",
  Events: "Explore and investigate collected security events.",
  Alerts: "Review and manage detected security alerts.",
  Incidents: "Track and manage security incidents.",
  Investigations: "Examine suspicious activity and investigation findings.",
  "Response Management": "Review, approve and execute response actions.",
  "Response Policies": "Manage your organization's automated response policies.",
  Integrations: "Connect security tools and external data sources.",
  "Users & Organizations": "Manage users and organization access.",
  Settings: "Configure your SEER environment.",
};

function severityLabel(value: number) {
  if (value >= 5) return "Critical";
  if (value >= 4) return "High";
  if (value >= 3) return "Medium";
  if (value >= 2) return "Low";
  return "Informational";
}

function formatDate(value: string) {
  if (!value) return "—";

  const date = new Date(value);

  return Number.isNaN(date.getTime())
    ? "—"
    : date.toLocaleString();
}

export default function App() {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [user, setUser] = useState<User | null>(null);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [activePage, setActivePage] = useState<Page>("Overview");

  const [loading, setLoading] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState("");
  const [alertSearch, setAlertSearch] = useState("");
  const [severityFilter, setSeverityFilter] = useState("All");
  const [statusFilter, setStatusFilter] = useState("All");
  const [sidebarOpen, setSidebarOpen] = useState(false);

  async function loadAlerts() {
    setRefreshing(true);
    setError("");

    try {
      const results = await api.getAlerts();
      setAlerts(results);
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Unable to load alerts."
      );
    } finally {
      setRefreshing(false);
    }
  }

  async function handleLogin(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setLoading(true);
    setError("");

    try {
      const result = await api.login(username, password);
      setAccessToken(result.access_token);

      const currentUser = await api.getMe();
      setUser(currentUser);

      const results = await api.getAlerts();
      setAlerts(results);
    } catch (err) {
      setAccessToken(null);
      setUser(null);
      setAlerts([]);

      setError(
        err instanceof Error ? err.message : "Unable to sign in."
      );
    } finally {
      setLoading(false);
    }
  }

  function handleLogout() {
    setAccessToken(null);
    setUser(null);
    setAlerts([]);
    setPassword("");
    setActivePage("Overview");
    setError("");
  }

  const openAlerts = alerts.filter(
    (alert) => alert.status?.toUpperCase() === "OPEN"
  );

  const highAlerts = alerts.filter(
    (alert) => alert.severity >= 4
  );

  const filteredAlerts = useMemo(() => {
    return alerts.filter((alert) => {
      const search = alertSearch.toLowerCase();

      const matchesSearch =
        !search ||
        alert.title?.toLowerCase().includes(search) ||
        alert.source?.toLowerCase().includes(search) ||
        alert.rule_name?.toLowerCase().includes(search) ||
        String(alert.id).includes(search);

      const matchesSeverity =
        severityFilter === "All" ||
        severityLabel(alert.severity) === severityFilter;

      const matchesStatus =
        statusFilter === "All" ||
        alert.status?.toUpperCase() === statusFilter.toUpperCase();

      return matchesSearch && matchesSeverity && matchesStatus;
    });
  }, [alerts, alertSearch, severityFilter, statusFilter]);

  const severityCounts = [5, 4, 3, 2, 1].map((severity) => ({
    severity,
    label: severityLabel(severity),
    count: alerts.filter((alert) => alert.severity === severity).length,
  }));

  if (!user) {
    return (
      <div className="login-screen">
        <form className="login-panel" onSubmit={handleLogin}>
          <div className="login-brand">
            <div className="brand-symbol">
              <Shield size={27} />
            </div>
            <div>
              <h1>SEER</h1>
              <span>SECURITY OPERATIONS</span>
            </div>
          </div>

          <div className="login-heading">
            <h2>Welcome back</h2>
            <p>Sign in to access your security operations platform.</p>
          </div>

          <label htmlFor="username">Email / Username</label>
          <input
            id="username"
            value={username}
            onChange={(event) => setUsername(event.target.value)}
            autoComplete="username"
            placeholder="Enter your username"
            required
          />

          <label htmlFor="password">Password</label>
          <input
            id="password"
            type="password"
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            autoComplete="current-password"
            placeholder="Enter your password"
            required
          />

          {error && <div className="error-message">{error}</div>}

          <button className="primary-button login-button" disabled={loading}>
            {loading ? "Signing in..." : "Sign in"}
          </button>

          <p className="login-footer">
            SEER · Security monitoring and response
          </p>
        </form>
      </div>
    );
  }

  return (
    <div className="seer-app">
      {sidebarOpen && (
        <button
          className="mobile-overlay"
          onClick={() => setSidebarOpen(false)}
          aria-label="Close navigation"
        />
      )}

      <aside className={`sidebar ${sidebarOpen ? "sidebar-open" : ""}`}>
        <div className="sidebar-brand">
          <div className="brand-symbol">
            <Shield size={23} />
          </div>
          <div>
            <h1>SEER</h1>
            <span>SECURITY OPERATIONS</span>
          </div>
          <button
            className="mobile-close"
            onClick={() => setSidebarOpen(false)}
            aria-label="Close navigation"
          >
            <X size={19} />
          </button>
        </div>

        <div className="organization-switcher">
          <div className="org-icon">
            <ShieldCheck size={18} />
          </div>
          <div className="org-details">
            <strong>Organization</strong>
            <span>Security workspace</span>
          </div>
          <ChevronDown size={15} />
        </div>

        <nav className="sidebar-navigation">
          {navigation.map((group) => (
            <div className="nav-group" key={group.heading}>
              <p className="nav-heading">{group.heading}</p>

              {group.items.map((item) => {
                const Icon = item.icon;
                const selected = activePage === item.name;

                return (
                  <button
                    key={item.name}
                    className={`nav-item ${selected ? "nav-item-active" : ""}`}
                    onClick={() => {
                      setActivePage(item.name as Page);
                      setSidebarOpen(false);
                    }}
                  >
                    <Icon size={18} strokeWidth={1.8} />
                    <span>{item.name}</span>

                    {item.name === "Alerts" && alerts.length > 0 && (
                      <span className="nav-count">{alerts.length}</span>
                    )}
                  </button>
                );
              })}
            </div>
          ))}
        </nav>

        <div className="sidebar-bottom">
          <div className="connection-indicator">
            <span className="connection-dot" />
            Backend connected
          </div>
          <div className="sidebar-version">SEER · Security platform</div>
        </div>
      </aside>

      <main className="main-area">
        <header className="topbar">
          <div className="topbar-left">
            <button
              className="mobile-menu"
              onClick={() => setSidebarOpen(true)}
              aria-label="Open navigation"
            >
              <Menu size={21} />
            </button>
            <div className="breadcrumb">
              <span>SEER</span>
              <span className="breadcrumb-separator">/</span>
              <strong>{activePage}</strong>
            </div>
          </div>

          <div className="topbar-right">
            <div className="user-details">
              <div className="user-avatar">
                {user.email.charAt(0).toUpperCase()}
              </div>
              <div className="user-text">
                <strong>{user.email}</strong>
                <span>{user.role}</span>
              </div>
            </div>

            <button
              className="icon-button"
              onClick={handleLogout}
              title="Sign out"
            >
              <LogOut size={18} />
            </button>
          </div>
        </header>

        <div className="page-content">
          <div className="page-heading">
            <div>
              <p className="eyebrow">SECURITY OPERATIONS CENTER</p>
              <h2>{activePage}</h2>
              <p className="page-description">
                {pageDescriptions[activePage]}
              </p>
            </div>

            <button
              className="secondary-button"
              onClick={loadAlerts}
              disabled={refreshing}
            >
              <RefreshCw
                size={15}
                className={refreshing ? "spin" : ""}
              />
              Refresh data
            </button>
          </div>

          {error && (
            <div className="error-banner">
              <AlertCircle size={17} />
              {error}
            </div>
          )}

          {activePage === "Overview" && (
            <>
              <section className="metric-grid">
                <MetricCard
                  icon={<Bell size={19} />}
                  label="Total alerts"
                  value={alerts.length}
                  note="Alerts retrieved from SEER"
                />

                <MetricCard
                  icon={<AlertTriangle size={19} />}
                  label="Open alerts"
                  value={openAlerts.length}
                  note="Currently awaiting review"
                  accent="warning"
                />

                <MetricCard
                  icon={<ShieldAlert size={19} />}
                  label="High / Critical"
                  value={highAlerts.length}
                  note="Severity 4 and 5"
                  accent="danger"
                />

                <MetricCard
                  icon={<Network size={19} />}
                  label="Alert sources"
                  value={new Set(alerts.map((a) => a.source)).size}
                  note="Distinct reporting sources"
                />
              </section>

              <section className="overview-grid">
                <div className="panel severity-panel">
                  <div className="panel-heading">
                    <div>
                      <h3>Alert severity</h3>
                      <p>Distribution of retrieved alerts</p>
                    </div>
                    <BarChart3 size={19} />
                  </div>

                  <div className="severity-list">
                    {severityCounts.map((item) => {
                      const percentage = alerts.length
                        ? (item.count / alerts.length) * 100
                        : 0;

                      return (
                        <div className="severity-row" key={item.severity}>
                          <div className="severity-label">
                            <span className={`severity-dot severity-${item.severity}`} />
                            <span>{item.label}</span>
                          </div>

                          <div className="severity-track">
                            <div
                              className={`severity-fill severity-fill-${item.severity}`}
                              style={{ width: `${percentage}%` }}
                            />
                          </div>

                          <strong>{item.count}</strong>
                        </div>
                      );
                    })}
                  </div>
                </div>

                <div className="panel status-panel">
                  <div className="panel-heading">
                    <div>
                      <h3>Alert status</h3>
                      <p>Current alert lifecycle status</p>
                    </div>
                    <Activity size={19} />
                  </div>

                  <div className="status-summary">
                    <div className="status-number">
                      <strong>{openAlerts.length}</strong>
                      <span>Open</span>
                    </div>
                    <div className="status-number">
                      <strong>
                        {alerts.filter(
                          (a) => a.status?.toUpperCase() === "ACKNOWLEDGED"
                        ).length}
                      </strong>
                      <span>Acknowledged</span>
                    </div>
                    <div className="status-number">
                      <strong>
                        {alerts.filter(
                          (a) => a.status?.toUpperCase() === "RESOLVED"
                        ).length}
                      </strong>
                      <span>Resolved</span>
                    </div>
                  </div>

                  <div className="status-note">
                    <Clock3 size={15} />
                    Based on the alerts currently returned by the API.
                  </div>
                </div>
              </section>

              <section className="panel recent-panel">
                <div className="panel-heading">
                  <div>
                    <h3>Recent alerts</h3>
                    <p>Latest alerts returned by your SEER backend</p>
                  </div>
                  <button
                    className="text-button"
                    onClick={() => setActivePage("Alerts")}
                  >
                    View all alerts
                  </button>
                </div>

                <AlertTable alerts={alerts.slice(0, 8)} />
              </section>
            </>
          )}

          {activePage === "Alerts" && (
            <section className="panel alerts-panel">
              <div className="alert-toolbar">
                <div className="search-box">
                  <Search size={17} />
                  <input
                    value={alertSearch}
                    onChange={(event) => setAlertSearch(event.target.value)}
                    placeholder="Search alerts, rules or sources..."
                  />
                </div>

                <select
                  value={severityFilter}
                  onChange={(event) => setSeverityFilter(event.target.value)}
                >
                  <option>All</option>
                  <option>Critical</option>
                  <option>High</option>
                  <option>Medium</option>
                  <option>Low</option>
                  <option>Informational</option>
                </select>

                <select
                  value={statusFilter}
                  onChange={(event) => setStatusFilter(event.target.value)}
                >
                  <option>All</option>
                  <option>OPEN</option>
                  <option>ACKNOWLEDGED</option>
                  <option>RESOLVED</option>
                </select>
              </div>

              <div className="table-info">
                Showing {filteredAlerts.length} of {alerts.length} alerts
              </div>

              <AlertTable alerts={filteredAlerts} />
            </section>
          )}

          {!["Overview", "Alerts"].includes(activePage) && (
            <section className="panel module-panel">
              <div className="module-icon">
                <Workflow size={27} />
              </div>
              <h3>{activePage}</h3>
              <p>
                This module is part of the SEER workspace. Its interface will
                be connected to the corresponding backend functionality next.
              </p>
              <div className="module-status">
                <Clock3 size={15} />
                Integration pending
              </div>
            </section>
          )}

          <footer className="page-footer">
            <span>SEER Security Operations</span>
            <span>Authenticated · Organization ID {user.organization_id}</span>
          </footer>
        </div>
      </main>
    </div>
  );
}

function MetricCard({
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

function AlertTable({ alerts }: { alerts: Alert[] }) {
  if (alerts.length === 0) {
    return (
      <div className="empty-state">
        <CheckCircle2 size={27} />
        <strong>No alerts to display</strong>
        <span>No records match the current view.</span>
      </div>
    );
  }

  return (
    <div className="table-scroll">
      <table className="alert-table">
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
          {alerts.map((alert) => (
            <tr key={alert.id}>
              <td className="alert-title-cell">
                <strong>{alert.title}</strong>
                <span>
                  {alert.rule_name || alert.alert_type} · #{alert.id}
                </span>
              </td>
              <td>{alert.source || "—"}</td>
              <td>
                <span className={`severity-badge severity-badge-${alert.severity}`}>
                  {severityLabel(alert.severity)}
                  <span>{alert.severity}/5</span>
                </span>
              </td>
              <td>
                <span className={`status-badge status-${alert.status?.toLowerCase()}`}>
                  {alert.status}
                </span>
              </td>
              <td className="date-cell">{formatDate(alert.detected_at)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
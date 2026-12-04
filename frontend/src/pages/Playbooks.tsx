import { useCallback, useEffect, useState } from "react";
import { ListOrdered, Plus, RefreshCw, Trash2 } from "lucide-react";

import {
  soc,
  type Playbook,
  type PlaybookAction,
  type PlaybookRun,
  type PlaybookStep,
} from "../lib/soc";
import { Empty, ErrorBanner, Field, Modal, SuccessBanner } from "../components/ui";
import { errorText, readable, severityLabel } from "../lib/format";

// What each run status means, in words an analyst can act on. CONTINUED is
// the one that matters: the steps ran and the attacker kept going.
const RUN_STATUS: Record<string, { label: string; tone: string }> = {
  RUNNING: { label: "Running", tone: "neutral" },
  WAITING_APPROVAL: { label: "Waiting for approval", tone: "warn" },
  VERIFYING: { label: "Checking whether it stopped", tone: "neutral" },
  STOPPED: { label: "Attack stopped", tone: "good" },
  CONTINUED: { label: "Still going", tone: "bad" },
  FAILED: { label: "A step failed", tone: "bad" },
  CANCELLED: { label: "Cancelled", tone: "neutral" },
};

const EMPTY_STEP: PlaybookStep = {
  action: "",
  parameters: {},
  continue_on_failure: false,
  auto_execute: false,
};

export default function PlaybooksPage({ isAdmin }: { isAdmin: boolean }) {
  const [playbooks, setPlaybooks] = useState<Playbook[]>([]);
  const [runs, setRuns] = useState<PlaybookRun[]>([]);
  const [actions, setActions] = useState<PlaybookAction[]>([]);
  const [creating, setCreating] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");

  const [draft, setDraft] = useState({
    name: "",
    description: "",
    rule_name: "*",
    minimum_severity: 4,
    verify_minutes: 10,
    steps: [EMPTY_STEP],
  });

  const load = useCallback(async () => {
    setLoading(true);
    setError("");

    try {
      const [list, runList, actionList] = await Promise.all([
        soc.playbooks(),
        soc.playbookRuns(),
        soc.playbookActions(),
      ]);
      setPlaybooks(list);
      setRuns(runList);
      setActions(actionList);
    } catch (err) {
      setError(errorText(err, "Something went wrong."));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  async function save() {
    setError("");

    try {
      await soc.createPlaybook({
        ...draft,
        enabled: false,
        steps: draft.steps.filter((step) => step.action),
      });
      setCreating(false);
      setDraft({
        name: "",
        description: "",
        rule_name: "*",
        minimum_severity: 4,
        verify_minutes: 10,
        steps: [EMPTY_STEP],
      });
      setSuccess("Playbook created. It stays off until you enable it.");
      await load();
    } catch (err) {
      setError(errorText(err, "Something went wrong."));
    }
  }

  async function toggle(playbook: Playbook) {
    setError("");

    // Turning a playbook on means SEER may act on real alerts, so confirm it.
    if (
      !playbook.enabled &&
      !window.confirm(
        `Enable "${playbook.name}"? SEER will run these ${playbook.steps.length} ` +
          "step(s) on matching alerts from now on."
      )
    ) {
      return;
    }

    try {
      await soc.updatePlaybook(playbook.id, { enabled: !playbook.enabled });
      await load();
    } catch (err) {
      setError(errorText(err, "Something went wrong."));
    }
  }

  async function remove(playbook: Playbook) {
    if (!window.confirm(`Delete "${playbook.name}"?`)) return;

    try {
      await soc.deletePlaybook(playbook.id);
      await load();
    } catch (err) {
      setError(errorText(err, "Something went wrong."));
    }
  }

  function setStep(index: number, changes: Partial<PlaybookStep>) {
    setDraft((current) => ({
      ...current,
      steps: current.steps.map((step, position) =>
        position === index ? { ...step, ...changes } : step
      ),
    }));
  }

  return (
    <div className="ev-page">
      <div className="ui-section-head">
        <div>
          <h2>Playbooks</h2>
          <p className="ui-muted">
            Several response actions in order, then a check on whether the attack
            actually stopped. Each step still follows the approval rules.
          </p>
        </div>
        <div className="ui-inline">
          <button className="secondary-button" onClick={() => void load()} disabled={loading}>
            <RefreshCw size={15} /> Refresh
          </button>
          {isAdmin && (
            <button className="primary-button" onClick={() => setCreating(true)}>
              <Plus size={15} /> New playbook
            </button>
          )}
        </div>
      </div>

      {error && <ErrorBanner message={error} />}
      {success && <SuccessBanner message={success} />}

      {playbooks.length === 0 && !loading ? (
        <Empty
          icon={<ListOrdered size={22} />}
          title="No playbooks yet"
          text="A playbook answers one kind of alert with several actions in order, then watches whether the attacker carried on."
        />
      ) : (
        <div className="ui-wrap">
          {playbooks.map((playbook) => (
            <div className="panel ev-panel" key={playbook.id}>
              <div className="ui-section-head">
                <div>
                  <h3>{playbook.name}</h3>
                  <p className="ui-muted">
                    {playbook.rule_name === "*" ? "Any rule" : readable(playbook.rule_name)}
                    {" · "}
                    {severityLabel(playbook.minimum_severity)} and above
                    {" · "}
                    {playbook.verify_minutes > 0
                      ? `checks for ${playbook.verify_minutes} min afterwards`
                      : "no check afterwards"}
                  </p>
                </div>
                <div className="ui-inline">
                  <span className={playbook.enabled ? "pill pill-good" : "pill"}>
                    {playbook.enabled ? "Enabled" : "Off"}
                  </span>
                  {isAdmin && (
                    <>
                      <button className="secondary-button" onClick={() => void toggle(playbook)}>
                        {playbook.enabled ? "Turn off" : "Enable"}
                      </button>
                      <button
                        className="icon-button"
                        title="Delete"
                        onClick={() => void remove(playbook)}
                      >
                        <Trash2 size={15} />
                      </button>
                    </>
                  )}
                </div>
              </div>

              {playbook.description && <p>{playbook.description}</p>}

              <ol className="playbook-steps">
                {playbook.steps.map((step, index) => (
                  <li key={index}>
                    <strong>{readable(step.action)}</strong>
                    {step.auto_execute && <span className="pill"> runs unattended</span>}
                    {step.continue_on_failure && (
                      <span className="pill"> carries on if it fails</span>
                    )}
                  </li>
                ))}
              </ol>
            </div>
          ))}
        </div>
      )}

      <h3 className="ui-section-title">Recent runs</h3>

      {runs.length === 0 ? (
        <Empty
          icon={<ListOrdered size={22} />}
          title="No runs yet"
          text="A run appears here the first time an alert matches an enabled playbook."
        />
      ) : (
        <div className="ui-wrap">
          {runs.map((run) => {
            const status = RUN_STATUS[run.status] ?? { label: run.status, tone: "neutral" };

            return (
              <div className="panel ev-panel" key={run.id}>
                <div className="ui-section-head">
                  <div>
                    <h3>
                      {run.subject_value ?? "Unknown subject"}{" "}
                      <span className={`pill pill-${status.tone}`}>{status.label}</span>
                    </h3>
                    <p className="ui-muted">
                      Alert #{run.alert_id} · started {new Date(run.started_at).toLocaleString()}
                    </p>
                  </div>
                </div>

                {run.outcome && <p>{run.outcome}</p>}

                <ol className="playbook-steps">
                  {run.step_results.map((result, index) => (
                    <li key={index}>
                      <strong>{readable(result.action)}</strong> — {readable(result.status)}
                      {result.error && <span className="step-error"> {result.error}</span>}
                    </li>
                  ))}
                </ol>
              </div>
            );
          })}
        </div>
      )}

      {creating && (
        <Modal
          title="New playbook"
          onClose={() => setCreating(false)}
          footer={
            <>
              <button className="secondary-button" onClick={() => setCreating(false)}>
                Cancel
              </button>
              <button
                className="primary-button"
                disabled={!draft.name || !draft.steps.some((step) => step.action)}
                onClick={() => void save()}
              >
                Create
              </button>
            </>
          }
        >
          <Field label="Name">
            <input
              className="ui-input"
              value={draft.name}
              onChange={(event) => setDraft({ ...draft, name: event.target.value })}
            />
          </Field>

          <Field label="What it is for">
            <input
              className="ui-input"
              value={draft.description}
              onChange={(event) => setDraft({ ...draft, description: event.target.value })}
            />
          </Field>

          <Field label="Detection rule" hint="Use * for any rule.">
            <input
              className="ui-input"
              value={draft.rule_name}
              onChange={(event) => setDraft({ ...draft, rule_name: event.target.value })}
            />
          </Field>

          <Field label="Minimum severity">
            <select
              className="ui-select"
              value={draft.minimum_severity}
              onChange={(event) =>
                setDraft({ ...draft, minimum_severity: Number(event.target.value) })
              }
            >
              {[1, 2, 3, 4, 5].map((value) => (
                <option key={value} value={value}>
                  {severityLabel(value)} and above
                </option>
              ))}
            </select>
          </Field>

          <Field
            label="Watch the attacker for"
            hint="After the steps run, SEER checks whether the activity carried on. Zero skips the check."
          >
            <select
              className="ui-select"
              value={draft.verify_minutes}
              onChange={(event) =>
                setDraft({ ...draft, verify_minutes: Number(event.target.value) })
              }
            >
              {[0, 5, 10, 30, 60].map((value) => (
                <option key={value} value={value}>
                  {value === 0 ? "Do not check" : `${value} minutes`}
                </option>
              ))}
            </select>
          </Field>

          {draft.steps.map((step, index) => {
            const definition = actions.find((item) => item.name === step.action);

            return (
              <Field key={index} label={`Step ${index + 1}`}>
                <select
                  className="ui-select"
                  value={step.action}
                  onChange={(event) => setStep(index, { action: event.target.value, auto_execute: false })}
                >
                  <option value="">Choose an action…</option>
                  {actions.map((item) => (
                    <option key={item.name} value={item.name}>
                      {readable(item.name)}
                      {item.destructive ? " (destructive)" : ""}
                    </option>
                  ))}
                </select>

                {definition && (
                  <>
                    <p className="ui-muted">{definition.description}</p>
                    <label className="ui-check">
                      <input
                        type="checkbox"
                        checked={step.continue_on_failure}
                        onChange={(event) =>
                          setStep(index, { continue_on_failure: event.target.checked })
                        }
                      />
                      Carry on if this step fails
                    </label>
                    {definition.can_run_unattended ? (
                      <label className="ui-check">
                        <input
                          type="checkbox"
                          checked={step.auto_execute}
                          onChange={(event) =>
                            setStep(index, { auto_execute: event.target.checked })
                          }
                        />
                        Run without waiting for approval
                      </label>
                    ) : (
                      <p className="ui-muted">
                        This action cannot be undone, so it always waits for approval.
                      </p>
                    )}
                  </>
                )}
              </Field>
            );
          })}

          {draft.steps.length < 10 && (
            <button
              type="button"
              className="secondary-button"
              onClick={() => setDraft({ ...draft, steps: [...draft.steps, EMPTY_STEP] })}
            >
              <Plus size={15} /> Add a step
            </button>
          )}
        </Modal>
      )}
    </div>
  );
}

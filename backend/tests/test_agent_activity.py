"""Activity and persistence observations from the SEER agent."""

import pytest

from app.services.ingestion.adapters.agent_telemetry import TELEMETRY_TYPES, AgentTelemetryAdapter
from tests.test_agent import add_device, env, key, observation, telemetry_payload  # noqa: F401
from tests.attack_samples import (
    CRON_DOWNLOAD_AND_RUN,
    CRON_ENCODED_PAYLOAD,
    CRON_REVERSE_SHELL_NETCAT,
    CRON_REVERSE_SHELL_SHELL_BUILTIN,
    WEB_SHELL_ASSERT,
    WEB_SHELL_CALLS_NAMED_FUNCTION,
    WEB_SHELL_EVALUATES_ENCODED_POST,
    WEB_SHELL_RUNS_QUERY_COMMAND,
)

adapter = AgentTelemetryAdapter()


def parse(kind, data):
    return adapter.parse(observation(kind, data))


def rule(event):
    return event.signal.rule if event.signal else None


def test_all_activity_types_are_accepted():
    for kind in ("login_session", "account_change", "ssh_key_change", "persistence_change", "file_integrity_change"):
        assert kind in TELEMETRY_TYPES


# ---- logins -------------------------------------------------------

def test_direct_root_login_from_the_network_is_a_signal():
    event = parse("login_session", {"state": "opened", "user": "root", "tty": "pts/0", "remote_ip": "185.199.108.153"})
    assert event.event_type == "session_opened" and event.source_ip == "185.199.108.153"
    assert rule(event) == "access:root_remote_login" and event.severity == 4


def test_ordinary_and_console_logins_and_logouts_raise_no_signal():
    assert rule(parse("login_session", {"state": "opened", "user": "alice", "tty": "pts/0", "remote_ip": "10.0.0.5"})) is None
    assert rule(parse("login_session", {"state": "opened", "user": "root", "tty": "tty1"})) is None
    closed = parse("login_session", {"state": "closed", "user": "root", "tty": "pts/0", "remote_ip": "1.2.3.4"})
    assert closed.event_type == "session_closed" and closed.signal is None


# ---- accounts and rights ------------------------------------------

def test_second_root_account_is_critical():
    event = parse("account_change", {"change": "root_account_added", "user": "toor", "uid": 0})
    assert rule(event) == "persistence:new_root_account" and event.severity == 5


def test_new_login_account_alerts_but_system_account_does_not():
    assert rule(parse("account_change", {"change": "user_added", "user": "svc", "can_log_in": True})) == "persistence:new_user"
    assert rule(parse("account_change", {"change": "user_added", "user": "_chrony", "can_log_in": False})) is None


def test_admin_group_membership_and_shell_enabled():
    sudo = parse("account_change", {"change": "admin_group_member_added", "group": "sudo", "user": "svc"})
    assert rule(sudo) == "privilege:admin_group_added" and sudo.severity == 5
    docker = parse("account_change", {"change": "admin_group_member_added", "group": "docker", "user": "svc"})
    assert docker.severity == 4
    assert rule(parse("account_change", {"change": "shell_enabled", "user": "daemon"})) == "persistence:account_shell_enabled"


def test_sudoers_severity_follows_what_was_granted():
    plain = parse("account_change", {"change": "sudoers_changed", "path": "/etc/sudoers.d/x", "rules": "bob ALL=(ALL) /usr/bin/apt"})
    nopass = parse("account_change", {"change": "sudoers_changed", "path": "/etc/sudoers.d/x", "rules": "bob ALL=(ALL) NOPASSWD: /usr/bin/apt"})
    everything = parse("account_change", {"change": "sudoers_changed", "path": "/etc/sudoers.d/x", "rules": "bob ALL=(ALL) NOPASSWD: ALL"})
    assert (plain.severity, nopass.severity, everything.severity) == (3, 4, 5)
    assert "passwordless" in everything.signal.title


# ---- SSH keys ------------------------------------------------------

def test_new_ssh_key_is_a_signal_and_root_is_critical():
    event = parse("ssh_key_change", {"change": "key_added", "user": "alice", "fingerprint": "SHA256:abc", "path": "/home/alice/.ssh/authorized_keys"})
    assert rule(event) == "persistence:ssh_key_added" and event.severity == 4
    root = parse("ssh_key_change", {"change": "key_added", "user": "root", "fingerprint": "SHA256:abc"})
    assert root.severity == 5
    assert parse("ssh_key_change", {"change": "key_removed", "user": "alice", "fingerprint": "SHA256:abc"}).signal is None


# ---- scheduled jobs and startup files -----------------------------

# The first four are real attacks kept in attack_samples (see that module for
# why they are encoded); the last two read as suspicious on their own.
@pytest.mark.parametrize("command", [
    CRON_DOWNLOAD_AND_RUN,
    CRON_REVERSE_SHELL_SHELL_BUILTIN,
    CRON_REVERSE_SHELL_NETCAT,
    CRON_ENCODED_PAYLOAD,
    "* * * * * root /tmp/.hidden/miner",
    "* * * * * root python3 -c 'import socket,os;s=socket.socket()'",
])
def test_suspicious_commands_in_scheduled_jobs_are_critical(command):
    event = parse("persistence_change", {"category": "cron", "change": "added", "path": "/etc/cron.d/x", "snippet": command})
    assert rule(event) == "persistence:suspicious_job" and event.severity == 5


def test_plain_cron_job_is_a_mild_signal_and_package_units_are_not():
    cron = parse("persistence_change", {"category": "cron", "change": "added", "path": "/etc/cron.d/backup", "snippet": "0 3 * * * root /usr/local/bin/backup"})
    assert rule(cron) == "persistence:new_scheduled_job" and cron.severity == 3
    unit = parse("persistence_change", {"category": "systemd", "change": "added", "path": "/etc/systemd/system/app.service", "snippet": "ExecStart=/usr/bin/app"})
    assert unit.signal is None
    user_unit = parse("persistence_change", {"category": "systemd", "change": "added", "path": "/home/a/.config/systemd/user/x.service", "snippet": "ExecStart=/usr/bin/app"})
    assert user_unit.severity == 4


def test_ld_so_preload_is_always_critical():
    event = parse("persistence_change", {"category": "preload", "change": "added", "path": "/etc/ld.so.preload", "snippet": "/lib/evil.so"})
    assert rule(event) == "persistence:ld_preload" and event.severity == 5


def test_removed_job_is_quiet():
    assert parse("persistence_change", {"category": "cron", "change": "removed", "path": "/etc/cron.d/x"}).signal is None


# ---- key files and web folders ------------------------------------

def test_weakened_ssh_server_settings():
    weak = parse("file_integrity_change", {"category": "sshd", "change": "modified", "path": "/etc/ssh/sshd_config", "snippet": "PermitRootLogin yes\nPasswordAuthentication yes"})
    assert rule(weak) == "integrity:ssh_config_weakened" and weak.severity == 4
    fine = parse("file_integrity_change", {"category": "sshd", "change": "modified", "path": "/etc/ssh/sshd_config", "snippet": "PermitRootLogin no"})
    assert rule(fine) == "integrity:critical_file_changed" and fine.severity == 3


@pytest.mark.parametrize("code", [
    WEB_SHELL_RUNS_QUERY_COMMAND,
    WEB_SHELL_EVALUATES_ENCODED_POST,
    WEB_SHELL_CALLS_NAMED_FUNCTION,
    WEB_SHELL_ASSERT,
])
def test_web_shell_patterns_are_critical(code):
    event = parse("file_integrity_change", {"category": "web", "change": "added", "path": "/var/www/html/wp-content/x.php", "snippet": code})
    assert rule(event) == "integrity:web_shell" and event.severity == 5


def test_web_scripts_ordinary_deploys_and_upload_folders():
    deploy = parse("file_integrity_change", {"category": "web", "change": "added", "path": "/var/www/app/src/Controller.php", "snippet": "<?php echo 'hi';"})
    assert deploy.signal is None
    upload = parse("file_integrity_change", {"category": "web", "change": "added", "path": "/var/www/app/uploads/avatar.php", "snippet": "<?php echo 'hi';"})
    assert rule(upload) == "integrity:script_in_upload_folder" and upload.severity == 4
    assert parse("file_integrity_change", {"category": "web", "change": "removed", "path": "/var/www/x.php"}).signal is None


# ---- through the real endpoint ------------------------------------

def test_activity_is_stored_attributed_and_alerted_once(env):
    client, admin, Session = env
    device = add_device(client, admin("a"))

    records = [
        observation("ssh_key_change", {"change": "key_added", "user": "root", "fingerprint": "SHA256:aaa", "path": "/root/.ssh/authorized_keys"}, n=1),
        observation("ssh_key_change", {"change": "key_added", "user": "root", "fingerprint": "SHA256:bbb", "path": "/root/.ssh/authorized_keys"}, n=2),
        observation("persistence_change", {"category": "cron", "change": "added", "path": "/etc/cron.d/x", "snippet": CRON_REVERSE_SHELL_NETCAT}, n=3),
    ]
    response = client.post("/api/v1/agent/ingest", headers=key(device), json=telemetry_payload(records)).json()
    assert response["stored"] == 3

    from app.models.alert import Alert
    from app.models.event import Event
    db = Session()
    rules = sorted(a.rule_name for a in db.query(Alert).all())
    assert rules == ["agent_telemetry:persistence:ssh_key_added", "agent_telemetry:persistence:suspicious_job"]
    assert all(e.data_source_id == device["id"] and e.hostname for e in db.query(Event).all())
    db.close()


def test_heartbeat_carries_sessions_and_coverage(env):
    client, admin, _ = env
    device = add_device(client, admin("a"))

    body = {
        "version": "0.2.0", "hostname": "web-01",
        "sessions": [{"user": "alice", "tty": "pts/0", "remote_ip": "10.0.0.5", "pid": 12, "since": 1700000000}],
        "coverage": {"ssh_keys": "partial: 2 key files unreadable", "accounts": "full"},
    }
    assert client.post("/api/v1/agent/heartbeat", headers=key(device), json=body).status_code == 200

    shown = [d for d in client.get("/api/v1/data-sources", headers=admin("a")).json() if d["id"] == device["id"]][0]
    assert shown["agent_info"]["sessions"][0]["user"] == "alice"
    assert shown["agent_info"]["coverage"]["ssh_keys"].startswith("partial")

    too_many = dict(body, coverage={f"a{i}": "x" for i in range(25)})
    assert client.post("/api/v1/agent/heartbeat", headers=key(device), json=too_many).status_code == 422

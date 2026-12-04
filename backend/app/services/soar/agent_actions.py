"""
Containment carried out by the SEER agent on the affected server.

These actions go through the same Response Management workflow as every
other action: requested, approved (or auto-approved by an organization's
policy), executed, audited. Executing one signs a command; the agent's
root helper does the work and reports back, and only then does the
response become SUCCEEDED or FAILED.
"""

import re
from typing import Any

from fastapi import HTTPException
from sqlalchemy.orm import Session

from app.models.alert import Alert
from app.models.data_source import DataSource
from app.models.event import Event
from app.services.agent_commands import (
    DEFAULT_BLOCK_SECONDS,
    DEFAULT_LOCK_SECONDS,
    create_command,
    response_ready,
)
from app.services.soar import targets
from app.services.soar.action_registry import action_registry


def _unprocessable(detail: str) -> HTTPException:
    return HTTPException(422, detail)


# Every agent action starts the same way: find the server the alert came from,
# make sure it belongs to the same customer as the alert, and make sure it is
# ready to act. Doing this once here keeps the three actions consistent.
def _event_and_device(db: Session, alert: Alert, parameters: dict) -> tuple[Event | None, DataSource]:
    event = targets._alert_event(db, alert)
    device_id = parameters.get("data_source_id") or (event.data_source_id if event else None)

    if not device_id:
        raise _unprocessable(
            "This alert did not come from a server running the SEER agent, "
            "so SEER cannot act on it there."
        )

    source = (
        db.query(DataSource)
        .filter(
            DataSource.id == int(device_id),
            DataSource.organization_id == alert.tenant_id,
            DataSource.product == "seer_agent",
        )
        .first()
    )

    if source is None:
        raise _unprocessable("The agent device for this alert was not found.")

    ready, reason = response_ready(source)

    if not ready:
        raise _unprocessable(reason)

    return event, source


def _clean_user(value: Any) -> str:
    user = str(value or "").strip()

    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.$-]{0,31}", user):
        raise _unprocessable(f"{user!r} is not a valid account name.")

    return user


def _duration(parameters: dict, default: int) -> int:
    try:
        return int(parameters.get("duration_seconds") or default)
    except (TypeError, ValueError):
        raise _unprocessable("duration_seconds must be a number.")


# The prepare_* functions run when a response is *requested*, before anyone
# approves it. They fill in defaults (target, duration, device) and reject bad
# targets early, so an analyst sees the problem now instead of after approval.
def prepare_block(db: Session, alert: Alert, parameters: dict) -> dict:
    event, source = _event_and_device(db, alert, parameters)
    ip_value = parameters.get("ip") or (event.source_ip if event else None)

    if not ip_value:
        raise _unprocessable("agent_block_ip needs an IP, and the alert's event has no source IP.")

    # Never block the address SEER sees the agent connecting from, or we
    # could cut the server off from SEER and lose the ability to undo it.
    protected = [value for value in (source.last_seen_ip, source.last_test_ip) if value]

    prepared = dict(parameters)
    prepared["ip"] = targets.validate_block_target(ip_value, protected)
    prepared["duration_seconds"] = _duration(parameters, DEFAULT_BLOCK_SECONDS)
    prepared["data_source_id"] = source.id
    prepared["device"] = source.name
    return prepared


def prepare_lock(db: Session, alert: Alert, parameters: dict) -> dict:
    event, source = _event_and_device(db, alert, parameters)
    user = _clean_user(parameters.get("user") or (event.username if event else None))

    # Locking root could lock the owner out completely, so it is refused here
    # and again on the server by the helper (two independent checks).
    if user == "root":
        raise _unprocessable("SEER will not lock the root account.")

    prepared = dict(parameters)
    prepared["user"] = user
    prepared["duration_seconds"] = _duration(parameters, DEFAULT_LOCK_SECONDS)
    prepared["data_source_id"] = source.id
    prepared["device"] = source.name
    return prepared


def prepare_end_session(db: Session, alert: Alert, parameters: dict) -> dict:
    event, source = _event_and_device(db, alert, parameters)
    user = _clean_user(parameters.get("user") or (event.username if event else None))

    tty, pid = parameters.get("tty"), parameters.get("pid")

    if not tty or not pid:
        # Find the live session from what the agent last reported.
        wanted_ip = event.source_ip if event is not None else None
        of_user = [
            item for item in ((source.agent_info or {}).get("sessions") or [])
            if item.get("user") == user
        ]
        sessions = [item for item in of_user if wanted_ip and item.get("remote_ip") == wanted_ip] or of_user

        if len(sessions) != 1:
            raise _unprocessable(
                f"SEER found {len(sessions)} sessions for {user}; name the one to end "
                "(tty and pid), or there is nothing to end."
            )

        tty, pid = sessions[0].get("tty"), sessions[0].get("pid")

    try:
        pid = int(pid)
    except (TypeError, ValueError):
        raise _unprocessable("pid must be a number.")

    prepared = dict(parameters)
    prepared.update({
        "user": user, "tty": str(tty), "pid": pid,
        "data_source_id": source.id, "device": source.name,
    })
    return prepared


def _handler(command_action: str, argument_names: tuple[str, ...]):
    def run(db: Session, alert: Alert, actor, parameters: dict) -> dict:
        source = db.get(DataSource, int(parameters["data_source_id"]))

        if source is None or source.organization_id != alert.tenant_id:
            raise HTTPException(404, "Device not found.")

        response_id = parameters.get("response_action_id")
        args = {name: parameters[name] for name in argument_names if name in parameters}

        command = create_command(db, source, command_action, args, response_action_id=response_id)
        db.commit()

        return {
            "pending": True,
            "command_id": command.id,
            "device": source.name,
            "dry_run": command.dry_run,
            "message": (
                f"Command {command_action} sent to {source.name}"
                + (" in practice mode (nothing will change)." if command.dry_run else ".")
            ),
        }

    return run


action_registry.register("agent_block_ip", _handler("block_ip", ("ip", "duration_seconds")))
action_registry.register("agent_lock_account", _handler("lock_account", ("user", "duration_seconds")))
action_registry.register("agent_end_session", _handler("end_session", ("user", "tty", "pid")))

targets.PARAMETER_PREPARERS.update({
    "agent_block_ip": prepare_block,
    "agent_lock_account": prepare_lock,
    "agent_end_session": prepare_end_session,
})

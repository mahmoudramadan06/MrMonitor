"""Role-based access control: role defaults plus per-user permission overrides.

Roles: admin (everything), operator (control machines, no settings/users),
viewer (read-only). Per-user overrides in User.permissions (JSON object of
flag -> bool) can grant or revoke individual flags.
"""
from __future__ import annotations

import json

FLAGS = (
    "can_reboot",             # system.reboot (admin only by default)
    "can_remediate",          # defender.scan / defender.update_signatures / updates.install (admin only)
    "can_kill",               # process.kill
    "can_manage_services",    # service.start/stop/restart
    "can_command",            # non-destructive commands (refresh, fetch_logs, inventory)
    "can_view_file_events",   # file/USB activity feeds and report sections
    "can_manage_settings",    # thresholds and server settings
    "can_manage_users",       # user administration
    "can_enroll",             # enrollment codes
    "can_ack",                # acknowledge alerts
    "can_maintenance",        # maintenance mode
)

ROLE_DEFAULTS: dict[str, dict[str, bool]] = {
    "admin": {f: True for f in FLAGS},
    "operator": {
        "can_reboot": False, "can_remediate": False, "can_kill": True, "can_manage_services": True, "can_command": True,
        "can_view_file_events": True, "can_manage_settings": False,
        "can_manage_users": False, "can_enroll": True, "can_ack": True,
        "can_maintenance": True,
    },
    "viewer": {f: False for f in FLAGS},
}

ROLES = tuple(ROLE_DEFAULTS)


def flags_for(role: str, permissions_json: str | None) -> dict[str, bool]:
    flags = dict(ROLE_DEFAULTS.get(role, ROLE_DEFAULTS["viewer"]))
    if permissions_json:
        try:
            overrides = json.loads(permissions_json)
        except (ValueError, TypeError):
            overrides = {}
        if isinstance(overrides, dict):
            for key, value in overrides.items():
                if key in FLAGS:
                    flags[key] = bool(value)
    return flags

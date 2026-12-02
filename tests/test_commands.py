"""Signed command verification: signature, expiry, replay, device binding, schema."""
import time
from datetime import datetime, timedelta, timezone

import pytest

from agent.commands.verifier import CommandRejected, CommandVerifier
from server.security import public_key_b64, sign_command

DEVICE = "11111111-1111-1111-1111-111111111111"


def make_command(**overrides):
    now = datetime.now(timezone.utc)
    cmd = {
        "id": "cmd_test_1",
        "device_id": DEVICE,
        "type": "process.kill",
        "params": {"pid": 4242, "create_time": 1733000000.0},
        "issued_at": now.isoformat().replace("+00:00", "Z"),
        "expires_at": (now + timedelta(seconds=60)).isoformat().replace("+00:00", "Z"),
        "nonce": "nonce-abc-123",
    }
    cmd.update(overrides)
    return cmd


def verifier():
    return CommandVerifier(public_key_b64(), DEVICE)


def test_valid_command_is_accepted():
    cmd = make_command()
    verifier().verify(cmd, sign_command(cmd))


def test_forged_signature_is_rejected():
    cmd = make_command()
    signature = sign_command(cmd)
    tampered = dict(cmd, params={"pid": 1, "create_time": 1733000000.0})
    with pytest.raises(CommandRejected, match="bad_signature"):
        verifier().verify(tampered, signature)


def test_expired_command_is_rejected():
    past = datetime.now(timezone.utc) - timedelta(minutes=5)
    cmd = make_command(expires_at=(past - timedelta(seconds=1)).isoformat().replace("+00:00", "Z"))
    with pytest.raises(CommandRejected, match="expired"):
        verifier().verify(cmd, sign_command(cmd))


def test_replayed_nonce_is_rejected():
    v = verifier()
    cmd = make_command()
    sig = sign_command(cmd)
    v.verify(cmd, sig)
    with pytest.raises(CommandRejected, match="nonce_replay"):
        v.verify(cmd, sig)


def test_command_for_another_device_is_rejected():
    cmd = make_command(device_id="22222222-2222-2222-2222-222222222222")
    with pytest.raises(CommandRejected, match="wrong_device"):
        verifier().verify(cmd, sign_command(cmd))


def test_unknown_command_type_is_rejected():
    cmd = make_command(type="shell.exec", params={"cmd": "whoami"})
    with pytest.raises(CommandRejected, match="command_type_not_allowed"):
        verifier().verify(cmd, sign_command(cmd))


def test_extra_parameters_are_rejected():
    cmd = make_command(params={"pid": 10, "create_time": 1.0, "command": "rm -rf /"})
    with pytest.raises(CommandRejected, match="unexpected_params"):
        verifier().verify(cmd, sign_command(cmd))


def test_wrong_parameter_type_is_rejected():
    cmd = make_command(params={"pid": "4242", "create_time": 1.0})
    with pytest.raises(CommandRejected, match="bad_param_type"):
        verifier().verify(cmd, sign_command(cmd))


def test_kill_refuses_self_and_supervisor():
    import os
    from agent.adapters.linux import LinuxAdapter
    a = LinuxAdapter()
    out = a.kill_process(os.getpid())
    assert out["ok"] is False and out["reason"] == "refused:self_or_supervisor"
    out = a.kill_process(os.getppid())
    assert out["ok"] is False and out["reason"] == "refused:self_or_supervisor"

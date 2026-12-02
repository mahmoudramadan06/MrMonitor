"""Per-person Telegram roles (spec 18 Q7)."""
from tests.test_bot import bot_env, msg, run  # noqa: F401  (fixture)
import pytest

from server import settings as st
from server.db import SessionLocal


def from_user(text, uid, name):
    m = msg(42, text)
    m["from"] = {"id": uid, "username": name}
    return m


def set_roles(v):
    s = SessionLocal()
    try:
        st.set_threshold(s, "bot_roles", v)
        s.commit()
    finally:
        s.close()


def test_parse_and_reject_junk():
    assert st.parse_bot_roles("1:admin, @Sara:operator") == {"1": "admin", "sara": "operator"}
    for bad in ("1:root", "nocolon", ":admin"):
        with pytest.raises(ValueError):
            st.parse_bot_roles(bad)


def test_roles_limit_commands(bot_env):
    try:
        set_roles("7:admin,sara:operator,omar:viewer")
        # viewer can read, cannot ack
        assert "Fleet:" in run(bot_env.handle_message(None, from_user("/status", 9, "omar")))
        out = run(bot_env.handle_message(None, from_user("/ack 1", 9, "omar")))
        assert "needs the operator role" in out
        # operator cannot reboot
        out = run(bot_env.handle_message(None, from_user("/reboot web", 8, "sara")))
        assert "needs the admin role" in out
        # admin by numeric id gets the confirm prompt
        out = run(bot_env.handle_message(None, from_user("/reboot web", 7, None)))
        assert "confirm" in out.lower()
        # someone in the chat but not listed is read-only
        out = run(bot_env.handle_message(None, from_user("/ack 1", 99, "stranger")))
        assert "needs the operator role" in out
    finally:
        set_roles("")


def test_empty_list_keeps_old_behaviour(bot_env):
    set_roles("")
    out = run(bot_env.handle_message(None, from_user("/reboot web", 99, "anyone")))
    assert "confirm" in out.lower()


def test_role_lowered_between_request_and_confirm(bot_env):
    try:
        set_roles("7:admin")
        out = run(bot_env.handle_message(None, from_user("/reboot web", 7, None)))
        assert "confirm" in out.lower()
        set_roles("7:operator")                      # demoted while the request was waiting
        out = run(bot_env.handle_message(None, from_user("/confirm", 7, None)))
        assert "needs the admin role" in out
        assert getattr(bot_env, "_pending", None) is None
    finally:
        set_roles("")

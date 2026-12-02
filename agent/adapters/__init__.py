from .base import CollectorResult, OSAdapter, error, ok, unknown, unsupported


def build_adapter() -> OSAdapter:
    import os

    if os.name == "nt":
        from .windows import WindowsAdapter

        return WindowsAdapter()
    from .linux import LinuxAdapter

    return LinuxAdapter()


__all__ = ["OSAdapter", "CollectorResult", "ok", "unknown", "unsupported", "error", "build_adapter"]

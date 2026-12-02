"""The generated service entry script must at least be valid Python (CI found two bugs in it)."""
import ast
from agent.winservice import ENTRY_TEMPLATE


def test_entry_template_compiles_and_uses_selector_loop():
    src = ENTRY_TEMPLATE.format(root="C:\\\\proj", data_dir="C:\\\\ProgramData\\\\MrMonitorAgent")
    ast.parse(src)
    assert "SelectorEventLoop" in src
    assert "servicemanager.servicemanager" not in src

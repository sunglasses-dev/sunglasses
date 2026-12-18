"""The inventory of every filesystem mutation install.py makes (check_then_act_audit.py) is a script, and a script no test runs can go red
without anybody seeing it. Each mutation has an entry that says why it is safe, and each entry has a mutation."""
import importlib.util
import pathlib

AUDIT = pathlib.Path(__file__).resolve().parent / "check_then_act_audit.py"


def test_every_mutation_in_install_has_an_entry_and_every_entry_has_a_mutation(capsys):
    spec = importlib.util.spec_from_file_location("check_then_act_audit", AUDIT)
    audit = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(audit)
    assert audit.main() == 0, capsys.readouterr().out[-1500:]

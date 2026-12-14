import pytest

from auditor import __version__
from auditor.__main__ import main


def test_version(capsys, monkeypatch):
    monkeypatch.setattr("sys.argv", ["auditor", "--version"])

    with pytest.raises(SystemExit) as exc_info:
        main()

    assert exc_info.value.code == 0
    assert capsys.readouterr().out == f"auditor {__version__}\n"

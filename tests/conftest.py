"""Testy nikdy nezapisují do skutečné datové složky Antiviru (testy, které ji potřebují, si ji nastaví samy)."""

import pytest


@pytest.fixture(autouse=True)
def _isolated_data_dir(tmp_path_factory, monkeypatch):
    monkeypatch.setenv("ANTIVIR_HOME", str(tmp_path_factory.mktemp("antivir-home")))

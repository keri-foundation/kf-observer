# -*- encoding: utf-8 -*-
"""Tests for the `start` keystore-opening path."""
import argparse

import pytest
from keri import Vrsn_2_0
from keri.app import Habery
from keri.db import dbing
from keri.kering import AuthError

from kfobserver.app.cli.commands import start

pytestmark = pytest.mark.usefixtures("keristore")


@pytest.fixture
def keristore(tmp_path, monkeypatch):
    """Point the default keystore location at a temp dir (hermetic)."""
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(dbing.LMDBer, "HeadDirPath", str(tmp_path / "var"))
    monkeypatch.setattr(dbing.LMDBer, "AltHeadDirPath", str(tmp_path))


def _noPromptArgs():
    """Args for a non-interactive start: no passcode, prompting disabled."""
    return argparse.Namespace(
        name="observer", base="", bran=None, noPrompt=True, configFile=None,
        configDir=None, alias="observer", boothost="127.0.0.1", bootport=0,
        host="127.0.0.1", http=0, observers=None, registrars=None,
        witnesses=None, poll=5.0, keypath=None, certpath=None, cafilepath=None,
    )


def test_start_reopens_passcodeless_keystore_without_prompt(monkeypatch):
    """A keystore created without a passcode reopens under --no-prompt.

    keripy records `''` (not None) as the aeid of an unencrypted keystore, so
    `start` must treat any falsy aeid as unencrypted.
    """
    hby = Habery(name="observer", temp=False, version=Vrsn_2_0)
    hby.close()

    opened = []

    def fakeSetup(hby, **kwa):
        opened.append(hby.name)
        return []

    monkeypatch.setattr(start.serving, "setup", fakeSetup)

    args = _noPromptArgs()

    start.runObserver(args, expire=0.01)

    assert opened == ["observer"]


def test_start_refuses_encrypted_keystore_without_passcode(monkeypatch):
    """A passcode-protected keystore is still refused under --no-prompt.

    Guards the security invariant behind `if not aeid:`: only an empty aeid
    counts as unencrypted, so a real aeid must never open without a passcode.
    """
    hby = Habery(
        name="observer", temp=False, version=Vrsn_2_0, bran="0123456789abcdefghijk"
    )
    assert hby.mgr.aeid
    hby.close()

    opened = []
    monkeypatch.setattr(start.serving, "setup", lambda hby, **kwa: opened.append(1))

    with pytest.raises(AuthError, match="passcode required.*prompting is disabled"):
        start.runObserver(_noPromptArgs(), expire=0.01)

    assert opened == []

"""tools/watch_lab.py without Docker: what it asks for and what it keeps."""
from __future__ import annotations

import io
import time

import pytest

from tools import watch_lab

RULES = [{"ports": [80, 8080]}, {"ports": [3306]}]


def test_only_ports_without_rules_are_read_as_http():
    published = {"3000/tcp": [{"HostPort": "3000"}], "80/tcp": None, "53/udp": None}
    assert watch_lab.extra_ports(published, RULES) == "3000"
    assert watch_lab.extra_ports({"80/tcp": None}, RULES) == ""


@pytest.fixture
def eight_hours_behind(monkeypatch):
    if not hasattr(time, "tzset"):
        pytest.skip("Windows cannot change the time zone of one process")
    monkeypatch.setenv("TZ", "PST8PDT")
    time.tzset()
    yield
    monkeypatch.undo()
    time.tzset()


def test_lines_are_moved_to_local_time_summer_and_winter(eight_hours_behind):
    assert watch_lab.in_local_time("[2026-12-24 03:00:00.007] [INFO] x\n") == \
        "[2026-12-23 19:00:00.007] [INFO] x\n"
    assert watch_lab.in_local_time("[2026-07-24 03:00:00.007] [INFO] x\n") == \
        "[2026-07-23 20:00:00.007] [INFO] x\n"


def test_only_log_lines_reach_the_log(eight_hours_behind):
    alert = "[2026-12-24 10:00:00.123] [ALERT] Detected X | SRC_IP: 192.0.2.9\n"
    local = alert.replace("10:00", "02:00")
    printed = ["====\n", "IPS -- ipsd\n", alert, "\n", "Monitoring ports: 80\n"]
    log, screen = io.StringIO(), io.StringIO()
    watch_lab.relay(printed, log, screen)
    assert log.getvalue() == local
    assert screen.getvalue() == "".join(printed).replace(alert, local)


def test_ipsd_joins_the_target_and_only_watches():
    command = watch_lab.run_command("labctl-dvwa", "")
    assert command[command.index("--network") + 1] == "container:labctl-dvwa"
    assert "IPS_MODE=alert" in command


def test_a_target_that_is_not_running_is_named(monkeypatch, capsys):
    monkeypatch.setattr(watch_lab.shutil, "which", lambda _: "docker")
    monkeypatch.setattr(watch_lab.subprocess, "run", lambda *a, **k: type(
        "R", (), {"returncode": 0, "stdout": "{}\n", "stderr": ""})())
    assert watch_lab.main(["dvwa"]) == 1
    assert "labctl up dvwa" in capsys.readouterr().err


def test_without_docker_it_says_so(monkeypatch, capsys):
    monkeypatch.setattr(watch_lab.shutil, "which", lambda _: None)
    assert watch_lab.main(["dvwa"]) == 1
    assert "Docker Desktop" in capsys.readouterr().err


def test_ipsd_is_removed_when_its_lines_cannot_be_written(monkeypatch, tmp_path):
    """Or Python would wait for it for ever, with nothing logged."""
    ran = []

    class Ipsd:
        stdout = iter(["[2026-12-24 10:00:00.123] [INFO] x\n"])
        __enter__ = lambda self: self
        __exit__ = lambda self, *_: ran.append("left")

    def run(command, **_):
        ran.append(" ".join(command))
        return type("R", (), {"returncode": 0, "stdout": '{"80/tcp": null}', "stderr": ""})()

    def full_disk(*_):
        raise OSError

    monkeypatch.setattr(watch_lab.shutil, "which", lambda _: "docker")
    monkeypatch.setattr(watch_lab.signal, "signal", lambda *_: None)
    monkeypatch.setattr(watch_lab.subprocess, "run", run)
    monkeypatch.setattr(watch_lab.subprocess, "Popen", lambda *a, **k: Ipsd())
    monkeypatch.setattr(watch_lab, "relay", full_disk)
    with pytest.raises(OSError):
        watch_lab.main(["dvwa", "--log", str(tmp_path / "x.log")])
    assert ran[-2:] == ["docker rm --force ipsd-labctl-dvwa", "left"]

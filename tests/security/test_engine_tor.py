"""Phase 7: Foldmate's own Tor for the engine's packages (bot_shell/engine_tor.py). The torrc, the
strict reading of Tor's answers, the start and the end, all with a fake process and control port:
nothing here starts tor.exe or reaches a network."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from bot_shell import engine_tor, lockdown, private_link
from bot_shell.private_link import LinkError

TOR_BYTES = b"MZ-synthetic tor"
PINS = {"tor.exe": hashlib.sha256(TOR_BYTES).hexdigest()}


def tor_folder(tmp_path: Path) -> Path:
    folder = tmp_path / "tor"
    folder.mkdir()
    (folder / "tor.exe").write_bytes(TOR_BYTES)
    return folder


class Running:
    def __init__(self) -> None:
        self.code: int | None = None
        self.ended = False

    def poll(self):
        return self.code

    def end(self):
        self.ended = True


class Control:
    def __init__(self, progress=(40, 100), listeners='net/listeners/socks="127.0.0.1:9555"'):
        self.progress = list(progress)
        self.listeners = listeners
        self.owned = False
        self.closed = False
        self.asked: list[str] = []

    async def authenticate(self, cookie):
        assert len(cookie) == private_link.COOKIE_BYTES
        self.owned = True

    async def bootstrap(self):
        return self.progress.pop(0) if len(self.progress) > 1 else self.progress[0]

    async def command(self, line):
        self.asked.append(line)
        return [self.listeners, "OK"]

    async def close(self):
        self.closed = True


def harness(tmp_path, control=None, *, write=True):
    state = {"argv": None, "running": Running(), "control": control or Control()}

    def launch(argv, home):
        state["argv"] = argv
        if write:
            (home / "control-port").write_text("PORT=127.0.0.1:9551\n", encoding="ascii")
            (home / "control-cookie").write_bytes(b"c" * private_link.COOKIE_BYTES)
        return state["running"]

    async def connect(port):
        state["port"] = port
        return state["control"]

    async def sleep(seconds):
        return None

    clock = iter(range(0, 10_000, 1))
    options = dict(
        pins=PINS, launch=launch, connect=connect, clock=lambda: next(clock), sleep=sleep
    )
    return state, options


def test_the_torrc_has_one_onion_only_socks_port_on_loopback_and_relays_nothing(tmp_path):
    text = engine_tor.torrc(tmp_path / "state")
    lines = text.splitlines()
    assert lines[0] == "SocksPort 127.0.0.1:auto OnionTrafficOnly"
    assert [line for line in lines if line.startswith("SocksPort")] == [lines[0]]
    assert {"ORPort 0", "DirPort 0", "ClientOnly 1", "SafeLogging 1"} <= set(lines)
    assert "ControlPort 127.0.0.1:auto" in lines
    assert not [line for line in lines if line.startswith(("HiddenService", "ExitRelay", "Bridge"))]


@pytest.mark.parametrize(
    "reply",
    [
        ['net/listeners/socks="0.0.0.0:9050"', "OK"],
        ['net/listeners/socks="127.0.0.1:9050 127.0.0.1:9051"', "OK"],
        ['net/listeners/socks="127.0.0.1:0"', "OK"],
        ['net/listeners/socks="127.0.0.1:99999"', "OK"],
        ['net/listeners/socks="127.0.0.1:9050"'],
        ['net/listeners/socks="[::1]:9050"', "OK"],
    ],
)
def test_only_one_loopback_socks_listener_is_taken(reply):
    with pytest.raises(LinkError):
        engine_tor.socks_port(reply)


def test_a_loopback_socks_listener_is_read():
    assert engine_tor.socks_port(['net/listeners/socks="127.0.0.1:9050"', "OK"]) == 9050


def test_pinned_finds_the_first_folder_with_the_pinned_tor(tmp_path):
    good = tor_folder(tmp_path)
    changed = tmp_path / "changed"
    changed.mkdir()
    (changed / "tor.exe").write_bytes(b"MZ-something else")
    assert engine_tor.pinned([tmp_path / "missing", changed, good], PINS) == good
    assert engine_tor.pinned([tmp_path / "missing", changed], PINS) is None


async def test_tor_starts_reaches_the_network_and_ends_with_the_block(tmp_path):
    state, options = harness(tmp_path)
    percents: list[int] = []
    home = tmp_path / "state"
    async with engine_tor.socks(
        home, tor_folder(tmp_path), progress=percents.append, **options
    ) as proxy:
        assert proxy == "socks5://127.0.0.1:9555"
        assert not state["running"].ended and not state["control"].closed
    assert percents == [40, 100] and state["port"] == 9551
    assert state["control"].asked == ["GETINFO net/listeners/socks"]
    assert state["control"].closed and state["running"].ended  # Owner gone, then its job.
    assert state["argv"][1:] == [
        "--defaults-torrc",
        str(home / "torrc-defaults"),
        "-f",
        str(home / "torrc"),
    ]
    assert (home / "torrc").read_text(encoding="utf-8") == engine_tor.torrc(home)
    assert (home / "torrc-defaults").read_bytes() == b""


async def test_an_error_inside_the_block_still_ends_tor(tmp_path):
    state, options = harness(tmp_path)
    with pytest.raises(RuntimeError, match="download broke"):
        async with engine_tor.socks(tmp_path / "state", tor_folder(tmp_path), **options):
            raise RuntimeError("download broke")
    assert state["control"].closed and state["running"].ended


async def test_a_tor_folder_that_doesnt_match_its_pins_is_never_launched(tmp_path):
    state, options = harness(tmp_path)
    folder = tor_folder(tmp_path)
    (folder / "extra.dll").write_bytes(b"MZ")
    with pytest.raises(LinkError) as raised:
        async with engine_tor.socks(tmp_path / "state", folder, **options):
            pytest.fail("never reached")
    assert str(raised.value) == engine_tor.CHANGED and state["argv"] is None


@pytest.mark.parametrize("failure", ["exits", "never_listens", "never_bootstraps", "listener"])
async def test_a_tor_that_doesnt_get_going_is_ended_and_says_so(tmp_path, failure):
    control = Control(
        progress=(10,) if failure == "never_bootstraps" else (100,),
        listeners='net/listeners/socks="0.0.0.0:9050"'
        if failure == "listener"
        else 'net/listeners/socks="127.0.0.1:9555"',
    )
    state, options = harness(tmp_path, control, write=failure not in ("exits", "never_listens"))
    if failure == "exits":
        state["running"].code = 1
    with pytest.raises(LinkError) as raised:
        async with engine_tor.socks(tmp_path / "state", tor_folder(tmp_path), **options):
            pytest.fail("never reached")
    assert state["running"].ended
    assert "private link" not in str(raised.value)  # This Tor's own words.


async def test_the_private_links_words_never_reach_the_engine(tmp_path):
    class Refusing(Control):
        async def authenticate(self, cookie):
            raise LinkError(
                "Tor's control port didn't prove it is the private link's Tor, so the private link is off."
            )

    state, options = harness(tmp_path, Refusing())
    with pytest.raises(LinkError) as raised:
        async with engine_tor.socks(tmp_path / "state", tor_folder(tmp_path), **options):
            pytest.fail("never reached")
    assert str(raised.value) == engine_tor.UNEXPECTED and state["running"].ended


async def test_a_launch_that_fails_is_a_link_error(tmp_path):
    _, options = harness(tmp_path)

    def launch(argv, home):
        raise OSError(5, "Access is denied")

    options["launch"] = launch
    with pytest.raises(LinkError, match="couldn't be started"):
        async with engine_tor.socks(tmp_path / "state", tor_folder(tmp_path), **options):
            pytest.fail("never reached")


async def test_lockdown_refuses_before_tor_starts_and_ends_it_while_starting(tmp_path, monkeypatch):
    state, options = harness(tmp_path)
    monkeypatch.setattr(lockdown, "_active", True)
    with pytest.raises(lockdown.LockdownError):
        async with engine_tor.socks(tmp_path / "state", tor_folder(tmp_path), **options):
            pytest.fail("never reached")
    assert state["argv"] is None  # Never launched.
    monkeypatch.setattr(lockdown, "_active", False)

    class TurnedOn(Control):
        async def bootstrap(self):
            monkeypatch.setattr(lockdown, "_active", True)
            return 30

    state, options = harness(tmp_path / "second", TurnedOn())
    (tmp_path / "second").mkdir()
    with pytest.raises(lockdown.LockdownError):
        async with engine_tor.socks(
            tmp_path / "second" / "state", tor_folder(tmp_path / "second"), **options
        ):
            pytest.fail("never reached")
    assert state["control"].closed and state["running"].ended


async def test_a_redirected_state_folder_is_refused_before_tor_starts(tmp_path):
    """Inspector's review of 208 (M11): Tor's state never goes through a link elsewhere."""
    state, options = harness(tmp_path)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    try:
        (tmp_path / "state").symlink_to(elsewhere, target_is_directory=True)
    except OSError:
        pytest.skip("This Windows account can't make symbolic links")
    with pytest.raises(LinkError, match="can't be redirected"):
        async with engine_tor.socks(tmp_path / "state", tor_folder(tmp_path), **options):
            pytest.fail("never reached")
    assert state["argv"] is None and not list(elsewhere.iterdir())


def restarting(tmp_path, tries):
    """Tor launched once per entry of ``tries`` (each its bootstrap answers, the last repeating):
    every launch gets its own process and control connection, all recorded."""
    state = {"launches": [], "controls": []}

    def launch(argv, home):
        (home / "control-port").write_text("PORT=127.0.0.1:9551\n", encoding="ascii")
        (home / "control-cookie").write_bytes(b"c" * private_link.COOKIE_BYTES)
        running = Running()
        state["launches"].append(running)
        return running

    async def connect(port):
        control = Control(progress=tries[len(state["controls"])])
        state["controls"].append(control)
        return control

    async def sleep(seconds):
        return None

    clock = iter(range(0, 100_000, 1))
    options = dict(
        pins=PINS, launch=launch, connect=connect, clock=lambda: next(clock), sleep=sleep
    )
    return state, options


async def test_a_stalled_bootstrap_gets_one_restart_with_the_same_state(tmp_path):
    """Measured 2026-10-06: three tries stuck at 57% while the same launch minutes later reached
    100% in 12-19 s (Inspector's review of 217)."""
    state, options = restarting(tmp_path, [(40, 57), (60, 100)])
    home = tmp_path / "state"
    (home / "data").mkdir(parents=True)
    (home / "data" / "cached-consensus").write_text("kept", encoding="ascii")
    percents = []
    async with engine_tor.socks(
        home, tor_folder(tmp_path), progress=percents.append, **options
    ) as proxy:
        assert proxy == "socks5://127.0.0.1:9555"
        first, second = state["launches"]
        assert first.ended and state["controls"][0].closed  # Ended before the second started.
        assert not second.ended
    assert len(state["launches"]) == 2 and state["launches"][1].ended
    assert (home / "data" / "cached-consensus").read_text(encoding="ascii") == "kept"
    assert percents[-1] == 100 and 57 in percents


async def test_a_second_try_that_never_finishes_fails_at_the_limit_and_ends_both(tmp_path):
    state, options = restarting(tmp_path, [(57,), (57,)])
    times = []
    clock = options["clock"]

    def tracked():
        times.append(clock())
        return times[-1]

    options["clock"] = tracked
    with pytest.raises(LinkError) as raised:
        async with engine_tor.socks(tmp_path / "state", tor_folder(tmp_path), **options):
            pytest.fail("never reached")
    assert str(raised.value) == engine_tor.NO_NETWORK
    assert len(state["launches"]) == 2 and all(r.ended for r in state["launches"])
    assert all(c.closed for c in state["controls"])
    # One limit for both tries together, not one each (the second doesn't start a new 180 s).
    assert times[-1] - times[0] < engine_tor.BOOTSTRAP_SECONDS + 30


async def test_the_second_try_waits_out_a_long_pause_and_still_succeeds(tmp_path):
    """Inspector's review of 218: the restart only ever adds a chance. A second try that sits
    longer than STALL_SECONDS (a slow link's "Connecting to a relay") and then rises succeeds."""
    state, options = restarting(tmp_path, [(57,), (*([5] * 30), 60, 100)])
    async with engine_tor.socks(tmp_path / "state", tor_folder(tmp_path), **options) as proxy:
        assert proxy == "socks5://127.0.0.1:9555"
    assert len(state["launches"]) == 2


async def test_the_overall_limit_holds_across_both_tries(tmp_path):
    """Inspector's M6 on 218: a bootstrap rising too slowly to stall, but past the overall
    limit across both tries, fails with NO_NETWORK at that limit."""
    crawl = tuple(range(1, 100))  # One point a poll: never stalls, never reaches 100 in time.
    state, options = restarting(tmp_path, [crawl])
    times = []
    clock = options["clock"]

    def tracked():
        times.append(clock())
        return times[-1]

    options["clock"] = tracked
    with pytest.raises(LinkError) as raised:
        async with engine_tor.socks(tmp_path / "state", tor_folder(tmp_path), **options):
            pytest.fail("never reached")
    assert str(raised.value) == engine_tor.NO_NETWORK and len(state["launches"]) == 1
    assert engine_tor.BOOTSTRAP_SECONDS < times[-1] - times[0] < 2 * engine_tor.BOOTSTRAP_SECONDS


async def test_a_slow_but_rising_bootstrap_is_never_restarted(tmp_path):
    rising = (*range(10, 100, 3), 100)  # A little each poll: never 45 s without a rise.
    state, options = restarting(tmp_path, [rising])
    async with engine_tor.socks(tmp_path / "state", tor_folder(tmp_path), **options):
        pass
    assert len(state["launches"]) == 1


async def test_lockdown_still_refuses_during_the_restarted_try(tmp_path, monkeypatch):
    class TurnsOn(Control):
        async def bootstrap(self):
            monkeypatch.setattr(lockdown, "_active", True)
            return 30

    state, options = restarting(tmp_path, [(57,), (30,)])
    original = options["connect"]

    async def connect(port):
        control = await original(port)
        if len(state["controls"]) == 2:  # The restarted Tor: lockdown comes on meanwhile.
            control.__class__ = TurnsOn
        return control

    options["connect"] = connect
    with pytest.raises(lockdown.LockdownError):
        async with engine_tor.socks(tmp_path / "state", tor_folder(tmp_path), **options):
            pytest.fail("never reached")
    assert len(state["launches"]) == 2 and all(r.ended for r in state["launches"])


async def test_the_stall_clock_starts_again_at_every_rise(tmp_path):
    """A pause shorter than STALL_SECONDS after progress is no stall, however long the whole
    bootstrap has taken."""
    pause = (*range(10, 50, 2), *([50] * 18), 100)  # 20 rising polls, then ~36 s at 50%.
    state, options = restarting(tmp_path, [pause])
    async with engine_tor.socks(tmp_path / "state", tor_folder(tmp_path), **options):
        pass
    assert len(state["launches"]) == 1


async def test_lockdown_coming_on_while_the_stalled_tor_ends_starts_no_other(tmp_path, monkeypatch):
    state, options = restarting(tmp_path, [(57,), (100,)])
    original = options["launch"]

    def launch(argv, home):
        running = original(argv, home)
        end = running.end

        def ended():
            end()
            monkeypatch.setattr(lockdown, "_active", True)  # Turned on as the first one ends.

        running.end = ended
        return running

    options["launch"] = launch
    with pytest.raises(lockdown.LockdownError):
        async with engine_tor.socks(tmp_path / "state", tor_folder(tmp_path), **options):
            pytest.fail("never reached")
    assert len(state["launches"]) == 1  # No second Tor reaches the network.

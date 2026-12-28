from __future__ import annotations

import io

from rich.console import Console

from fixtures.fakes import (
    FakeClock,
    FakeEnricher,
    FakeInspector,
    FakeSocketSource,
    FakeSource,
    entry,
    socket_entry,
)
from threatlens.collectors.network_collector import NetworkCollector
from threatlens.collectors.process_collector import ProcessCollector
from threatlens.config import Config
from threatlens.core.engine import Engine
from threatlens.core.models import (
    ActionOutcome,
    ActionType,
    Confidence,
    DetectionResult,
    EventType,
    Evidence,
    ProcessInfo,
    ResponseAction,
    RuleCategory,
    SecurityEvent,
)
from threatlens.detection.alerting import AlertManager
from threatlens.detection.engine import DetectionEngine
from threatlens.detection.rules import build_rules
from threatlens.detection.settings import DetectionSettings
from threatlens.errors import ProcessNotFoundError
from threatlens.response.memory import MemoryTrimmer
from threatlens.response.process_control import ProcessController
from threatlens.response.protection import ProtectionPolicy
from threatlens.response.response_manager import ResponseManager
from threatlens.ui.dashboard import Dashboard, ModalKind
from threatlens.ui.keyreader import KeyReader


class StateCollector:
    """collect_pid answers from the engine's state, as the real collector would from the OS."""

    def __init__(self, engine: Engine) -> None:
        self._engine = engine

    def collect_pid(self, pid: int) -> ProcessInfo:
        for process in self._engine.state.processes():
            if process.pid == pid:
                return process
        raise ProcessNotFoundError(pid)


class RecordingControl:
    def __init__(self) -> None:
        self.calls: list[tuple[str, int]] = []

    def suspend(self, pid: int) -> None:
        self.calls.append(("suspend", pid))

    def resume(self, pid: int) -> None:
        self.calls.append(("resume", pid))

    def terminate(self, pid: int) -> None:
        self.calls.append(("terminate", pid))


class Harness:
    def __init__(self) -> None:
        clock = FakeClock()

        def collector() -> ProcessCollector:
            source = FakeSource(
                [
                    entry(4, ppid=0, name="System"),
                    entry(100, name="chrome.exe"),
                    entry(200, name="notepad.exe"),
                ]
            )
            return ProcessCollector(
                source, FakeInspector(), clock=clock.now, monotonic=clock.monotonic, cpu_count=2
            )

        sockets = FakeSocketSource([socket_entry(100, "10.0.0.5", 50000, "93.184.216.34", 443)])
        self.engine = Engine(
            Config(),
            process_collector=collector(),
            network_collector=NetworkCollector(sockets, clock=clock.now),
            attribution_collector=collector(),
            enricher=FakeEnricher(),  # type: ignore[arg-type]
            clock=clock.now,
        )
        settings = DetectionSettings.from_config(Config())
        detection = DetectionEngine(build_rules(settings), self.engine.state)
        alerts = self.alerts = AlertManager(40, running_check=self.engine.state.is_running)
        self.control = RecordingControl()
        self.audit: list[ResponseAction] = []
        self.trimmed: list[int] = []
        used = iter([6_000_000_000, 5_000_000_000])
        trimmer = MemoryTrimmer(
            trim=self.trimmed.append,
            pids=lambda: [0, 4, 100, 200],
            used_bytes=lambda: next(used),
        )
        responses = ResponseManager(
            ProcessController(StateCollector(self.engine), self.control),  # type: ignore[arg-type]
            ProtectionPolicy(frozenset(), own_pid=1),
            memory=trimmer,
            audit=self.audit.append,
            requested_by="tester",
        )
        self.console = Console(file=io.StringIO(), width=140, height=40, force_terminal=False)
        self.dashboard = Dashboard(
            self.console,
            self.engine,
            detection,
            alerts,
            elevated=False,
            refresh=1.0,
            responses=responses,
        )
        self.engine.subscribe("dashboard", self.dashboard.on_event)
        self.engine.run_cycle()

    def press(self, *keys: str) -> bool:
        return self.dashboard._handle_keys(FakeKeys(list(keys)))

    def flag(self, pid: int, score: int, rule_id: str = "PROC-005") -> None:
        process = self.engine.state.process_by_pid(pid)
        assert process is not None
        self.alerts.handle(
            DetectionResult(
                rule_id=rule_id,
                rule_name="Test rule",
                category=RuleCategory.MASQUERADE,
                score=score,
                confidence=Confidence.HIGH,
                summary="test",
                evidence=(Evidence(description="Runs from an odd folder", value="C:\\Temp"),),
                process_key=process.process_key,
                pid=pid,
                process_name=process.name,
            )
        )

    def shown_pids(self) -> list[int]:
        return [p.pid for p in self.dashboard._ordered()]

    def screen(self) -> str:
        with self.console.capture() as capture:
            self.console.print(self.dashboard.render())
        return capture.get()


class FakeKeys(KeyReader):
    def __init__(self, keys: list[str]) -> None:
        super().__init__()
        self._keys = keys

    def get(self) -> str | None:
        return self._keys.pop(0) if self._keys else None


def test_dashboard_renders_populated_state() -> None:
    h = Harness()
    output = h.screen()
    assert "THREATLENS" in output
    assert "PROCESSES" in output and "NETWORK" in output and "ALERTS" in output
    assert "chrome.exe" in output and "clear RAM" in output


def test_key_handling_changes_options_and_quits() -> None:
    h = Harness()
    assert h.press("m") is True
    assert h.dashboard._options.process_sort == "memory"
    assert h.press("l") is True
    assert h.dashboard._options.show_loopback is True
    assert h.press("q") is False


def test_arrow_keys_select_and_selection_follows_the_process() -> None:
    h = Harness()
    assert h.dashboard.selected_process() is None  # nothing selected until the user navigates
    h.press("DOWN")
    assert h.dashboard.selected_process().pid == 4  # type: ignore[union-attr]
    h.press("DOWN", "DOWN", "DOWN")  # clamps at the last row
    assert h.dashboard.selected_process().pid == 200  # type: ignore[union-attr]
    h.press("n")  # re-sort by name: notepad.exe is now in a different row, still selected
    assert h.dashboard.selected_process().pid == 200  # type: ignore[union-attr]
    h.press("HOME")
    assert h.dashboard.selected_process().name == "chrome.exe"  # type: ignore[union-attr]
    assert "2/3" not in h.screen() and "1/3" in h.screen()


def test_stop_requires_a_selection() -> None:
    h = Harness()
    h.press("t")
    assert h.dashboard._modal is None
    assert "Select a process first" in h.screen()
    assert h.control.calls == []


def test_stop_confirmed_terminates_selected_process_and_audits() -> None:
    h = Harness()
    h.press("END", "t")  # notepad.exe
    assert h.dashboard._modal is not None and h.dashboard._modal.kind is ModalKind.STOP
    screen = h.screen()
    assert "STOP PROCESS" in screen and "notepad.exe" in screen
    assert h.control.calls == []  # nothing happens before confirmation
    h.press("y")
    assert h.control.calls == [("terminate", 200)]
    assert [(a.action_type, a.outcome) for a in h.audit] == [
        (ActionType.TERMINATE_PROCESS, ActionOutcome.SUCCEEDED)
    ]
    assert "Stopped notepad.exe (PID 200)" in h.screen()


def test_stop_cancelled_does_nothing_but_is_audited() -> None:
    h = Harness()
    h.press("END", "DELETE", "n")
    assert h.control.calls == []
    assert [a.outcome for a in h.audit] == [ActionOutcome.CANCELLED]
    assert h.dashboard._modal is None


def test_protected_process_is_refused_without_confirmation() -> None:
    h = Harness()
    h.press("DOWN", "t")  # System (PID 4)
    screen = h.screen()
    assert "protected and cannot be stopped" in screen
    h.press("y")  # there is nothing to confirm: this only closes the notice
    assert h.control.calls == []
    assert [a.outcome for a in h.audit] == [ActionOutcome.DENIED_BY_POLICY]
    assert h.dashboard._modal is None


def test_clear_ram_confirmed_runs_in_background_and_reports() -> None:
    h = Harness()
    h.press("c")
    assert "CLEAR RAM" in h.screen() and h.trimmed == []
    h.press("y")
    h.dashboard.wait_for_background_work(5)
    assert h.trimmed == [100, 200]  # kernel pseudo-processes are skipped
    (action,) = h.audit
    assert action.action_type is ActionType.TRIM_WORKING_SETS
    assert action.outcome is ActionOutcome.SUCCEEDED
    assert action.details["freed_bytes"] == 1_000_000_000
    assert "Cleared RAM: freed" in h.screen()


def test_clear_ram_cancel() -> None:
    h = Harness()
    h.press("c", "\x1b")
    assert h.trimmed == []
    assert [a.outcome for a in h.audit] == [ActionOutcome.CANCELLED]


def test_escape_closes_a_dialog_before_quitting() -> None:
    h = Harness()
    assert h.press("c", "\x1b") is True  # closes the dialog
    assert h.press("\x1b") is False  # now quits


def test_pause_freezes_lists() -> None:
    h = Harness()
    h.press(" ")
    frozen = h.dashboard._data()
    h.engine.run_cycle()
    assert h.dashboard._data() is frozen
    h.press(" ")
    assert h.dashboard._data() is not frozen


def test_dashboard_without_actions_explains() -> None:
    h = Harness()
    h.dashboard._responses = None
    h.press("DOWN", "t", "c")
    assert h.dashboard._modal is None
    assert "not available" in h.screen()


def test_sort_by_risk_puts_flagged_processes_first() -> None:
    h = Harness()
    h.flag(200, 58)
    h.press("r")
    assert h.shown_pids()[0] == 200
    screen = h.screen()
    assert "sort: risk" in screen and "58 MEDIUM" in screen


def test_filter_matches_name_and_pid_prefix_and_escape_clears_it() -> None:
    h = Harness()
    h.press("/", *"NOTE")
    assert h.shown_pids() == [200]
    assert "1 of 3" in h.screen()
    h.press(*["BACKSPACE"] * 4, *"10", "ENTER")
    assert h.shown_pids() == [100]
    assert h.press("\x1b") is True  # clears the filter instead of quitting
    assert len(h.shown_pids()) == 3
    assert h.press("\x1b") is False


def test_filter_with_no_matches_is_harmless_and_can_be_cleared() -> None:
    h = Harness()
    h.press("END")  # notepad.exe
    h.press("/", *"zzz")
    assert h.shown_pids() == []
    assert "0 of 3" in h.screen()  # says why the list is empty, and still renders
    assert h.dashboard.selected_process() is None
    h.press("ENTER", "DOWN", "UP", "PGDN", "END", "ENTER", "t")  # nothing to move to or act on
    assert h.dashboard.selected_process() is None
    assert h.dashboard._options.inspecting is False
    assert h.dashboard._modal is None and h.control.calls == []
    assert h.press("\x1b") is True  # clears the filter instead of quitting
    assert sorted(h.shown_pids()) == [4, 100, 200]
    assert "0 of 3" not in h.screen()


def test_selection_stays_on_the_process_when_risk_reorders_the_list() -> None:
    h = Harness()
    h.flag(100, 45)
    h.press("r")
    h.press("END")
    selected = h.dashboard.selected_process()
    assert selected is not None
    pid = selected.pid
    assert h.shown_pids()[0] == 100 and h.shown_pids()[-1] == pid
    assert "3/3" in h.screen()
    h.flag(pid, 60)  # a new, higher alert moves the row to the top with no key pressed
    assert h.shown_pids()[0] == pid
    assert h.dashboard.selected_process().pid == pid  # type: ignore[union-attr]
    assert "1/3" in h.screen()
    h.press("ENTER")  # and inspect opens that same process
    assert h.dashboard._options.inspecting is True
    assert "Runs from an odd folder" in h.screen() and h.dashboard.selected_process().pid == pid  # type: ignore[union-attr]


def test_letters_typed_into_the_filter_are_never_commands() -> None:
    h = Harness()
    h.press("END")
    assert h.press("/", *"qtc", "DELETE") is True  # quit / stop / clear RAM keys, as text
    assert h.dashboard._options.filter_text == "qtc"
    assert h.dashboard._modal is None
    assert h.control.calls == [] and h.audit == []


def test_filter_that_hides_the_selection_clears_it() -> None:
    h = Harness()
    h.press("END")  # notepad.exe
    h.press("/", *"chrome", "ENTER")
    assert h.dashboard.selected_process() is None  # not silently moved onto chrome.exe
    h.press("t")
    assert h.dashboard._modal is None


def test_enter_inspects_the_selected_process_with_its_evidence() -> None:
    h = Harness()
    h.flag(200, 58)
    h.press("ENTER")
    assert "INSPECT" not in h.screen()  # nothing selected yet
    h.press("r", "HOME", "ENTER")
    screen = h.screen()
    assert "INSPECT" in screen and "58/100 MEDIUM" in screen
    assert "PROC-005" in screen and "Runs from an odd folder" in screen
    h.press("DOWN")  # the panel follows the selection
    assert "No rule has matched this process" in h.screen()
    assert h.press("\x1b") is True
    assert "INSPECT" not in h.screen()


def test_inspect_shows_signals_below_the_alert_threshold() -> None:
    h = Harness()
    h.flag(200, 25)
    assert h.alerts.alerts() == []
    h.press("END", "ENTER")
    screen = h.screen()
    assert "25/100 LOW" in screen and "Below the alert threshold (40)" in screen


def test_ticker_ignores_inventory_and_enrichment() -> None:
    h = Harness()
    h.dashboard._recents.events.clear()
    for kind in (EventType.PROCESS_DISCOVERED, EventType.PROCESS_ENRICHED):
        h.dashboard.on_event(SecurityEvent(event_type=kind, source="test", data={"name": "a.exe"}))
    assert h.dashboard._recents.events == []
    h.dashboard.on_event(
        SecurityEvent(
            event_type=EventType.PROCESS_STARTED,
            source="test",
            pid=7,
            data={"name": "new\x1b.exe", "parent_name": "cmd.exe"},
        )
    )
    screen = h.screen()
    assert "started" in screen and "new\\x1b.exe (7) ← cmd.exe" in screen


def test_quit_hint_survives_a_narrow_terminal() -> None:
    h = Harness()
    h.console.width = 80
    assert " quit" in h.screen()


def test_remote_address_is_readable_at_the_default_terminal_width() -> None:
    h = Harness()
    h.console.width = 120
    screen = h.screen()
    assert "93.184.216.34:443" in screen and "chrome.exe" in screen
    assert "STATE" not in screen  # dropped to make room
    h.console.width = 150
    assert "STATE" in h.screen()

"""The dashboard's inspect panel: what the selected process is, and why it was flagged.

It renders the detections the running engine has already recorded, including signals too weak to
raise an alert, so a score is never shown without the evidence behind it.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Final

from rich.console import Group, RenderableType
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from threatlens.core.models import (
    CorrelatedConnection,
    DetectionResult,
    ProcessInfo,
    Severity,
)
from threatlens.detection.scoring import score_detections
from threatlens.ui import colors
from threatlens.ui.detection_views import evidence_lines
from threatlens.ui.formatting import (
    field_or_reason,
    format_bytes,
    format_percent,
    sanitize_display,
)
from threatlens.ui.process_views import signature_detail
from threatlens.utils.networking import format_endpoint
from threatlens.utils.time import format_local

_GAUGE_CELLS: Final = 24
_MAX_REMOTES: Final = 3


def _field(process: ProcessInfo, name: str, value: object | None) -> Text:
    text, placeholder = field_or_reason(process, name, value)
    return Text(text, style=colors.MUTED if placeholder else "")


def _network_summary(connections: Sequence[CorrelatedConnection]) -> Text:
    remotes = dict.fromkeys(
        format_endpoint(c.connection.remote_address, c.connection.remote_port)
        for c in connections
        if c.connection.remote_address is not None
    )
    if not connections:
        return Text("no sockets", style=colors.MUTED)
    text = Text(f"{len(connections)} sockets")
    if remotes:
        shown = list(remotes)[:_MAX_REMOTES]
        more = len(remotes) - len(shown)
        text.append(f"  → {', '.join(shown)}", style=colors.MUTED)
        if more:
            text.append(f" +{more} more", style=colors.MUTED)
    return text


def _risk_line(score: int, severity: Severity) -> Text:
    style = colors.SEVERITY_STYLES[severity]
    filled = round(score / 100 * _GAUGE_CELLS)
    # CRITICAL is styled as white on red, which is right for a label but not for a bar.
    bar_style = "bold red" if severity is Severity.CRITICAL else style
    line = Text("█" * filled, style=bar_style)
    line.append("─" * (_GAUGE_CELLS - filled), style=colors.MUTED)
    line.append(f"  {score}/100 ", style="bold")
    line.append(severity.value, style=style)
    return line


def _detection_block(result: DetectionResult) -> Group:
    header = Text()
    header.append(f"{result.rule_id}  ", style="bold")
    header.append(sanitize_display(result.rule_name), style="bold")
    header.append(f"  +{result.score}", style="yellow")
    return Group(header, evidence_lines(result, "  "))


def inspect_panel(
    process: ProcessInfo,
    *,
    parent: ProcessInfo | None,
    connections: Sequence[CorrelatedConnection],
    detections: Sequence[DetectionResult],
    alert_threshold: int,
) -> Panel:
    grid = Table.grid(padding=(0, 2))
    grid.add_column(style=colors.LABEL, no_wrap=True)
    grid.add_column(overflow="fold")
    name = Text(sanitize_display(process.name), style="bold")
    name.append(f"  (PID {process.pid})", style=colors.MUTED)
    grid.add_row("Process", name)
    grid.add_row(
        "Started by",
        Text(sanitize_display(f"{parent.name} ({parent.pid})"))
        if parent is not None
        else Text("no verifiable parent", style=colors.MUTED),
    )
    grid.add_row("Started at", Text(format_local(process.create_time)))
    grid.add_row("User", _field(process, "username", process.username))
    grid.add_row("Path", _field(process, "exe", process.exe))
    grid.add_row("Signature", signature_detail(process))
    grid.add_row(
        "Resources",
        Text(
            f"CPU {format_percent(process.cpu_percent)}%  ·  "
            f"{format_bytes(process.working_set)}  ·  {process.num_threads or 0} threads"
        ),
    )
    grid.add_row("Network", _network_summary(connections))

    # Repeat detections of one rule carry the same evidence; keep the strongest, as scoring does.
    strongest: dict[str, DetectionResult] = {}
    for result in detections:
        held = strongest.get(result.rule_id)
        if held is None or result.score > held.score:
            strongest[result.rule_id] = result
    parts: list[RenderableType] = [grid, Text("")]
    if strongest:
        risk = score_detections(list(strongest.values()))
        parts.append(_risk_line(risk.score, risk.severity))
        if risk.score < alert_threshold:
            parts.append(
                Text(f"Below the alert threshold ({alert_threshold}).", style=colors.MUTED)
            )
        for result in sorted(strongest.values(), key=lambda r: -r.score):
            parts += [Text(""), _detection_block(result)]
        parts += [Text(""), Text("A signal to investigate, not a verdict.", style=colors.MUTED)]
    else:
        parts.append(Text("No rule has matched this process.", style="green"))
    return Panel(
        Group(*parts),
        title="INSPECT",
        title_align="left",
        subtitle=Text("↑↓ next process · T stop · Esc close", style=colors.MUTED),
        subtitle_align="right",
        border_style="yellow" if strongest else "cyan",
    )

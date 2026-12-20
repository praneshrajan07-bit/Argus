"""Deterministic Server-Rendered Tufte Forensic SVG Lenses & Cryptographic Revision Diff Workpapers.

Pure Stratum-`S4` module (zero web frameworks, zero SMT solver, zero third-party charting libs, zero inline `style=`):
  1. `render_forensic_topology_and_timeline_svg(vm)`: renders two side-by-side archival vector canvases directly from
     the verified `InspectorViewModel`:
       - Directed Entity -> Account -> Counterparty Money-Flow Conservation diagram (exact `Decimal` lane totals,
         non-color stroke geometry encoding Cited / Context / Ineligible legs);
       - Chronological Structuring & Statutory-Floor Swimlane (`UTC` time x conserved net amount, marking the
         statutory threshold floor and `SR 26-2 [80%, 100%)` adversarial near-miss band).
     Works 100% with JavaScript disabled, prints at vector resolution, honors `@media (forced-colors: active)`, and
     exposes `data-tx-id` / `data-tx-ids` bindings for 4-way bidirectional Defractor illumination in `inspector.js`.
  2. `build_revision_diff_view_model(base_vm, head_vm)` + `render_revision_diff_html` / `render_revision_diff_markdown`:
     computes a single-source cryptographic revision delta proving whether underlying evidence (`ledger_digest`,
     `policy_digest`, `sql_proof_digest`, `settlement_anchor_digest`, `computed_totals`, `subject_id`) remained
     bit-invariant across `Rev N -> Rev M` resealing while documenting `TypedHole`, SoD, FinCEN XML, and `5W+H`
     narrative transitions with non-color geometric diff tokens and `CaMeL` + 128-bit CSPRNG Spotlighting on `/md`.
"""
from __future__ import annotations

import difflib
import re
from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any

from ..canonical import canonical_digest, decimal_string, exact_sum, parse_utc_timestamp
from ..confidentiality import assert_zero_privileged_material
from .security import (
    HTML_META_CSP,
    compute_sri_sha384,
    escape_html_text,
    generate_spotlighting_nonce,
    make_safe_dom_id,
    sanitize_inline_markdown_code,
    spotlight_close_fence,
    spotlight_open_fence,
    spotlight_untrusted_text,
)
from .view_model import InspectorViewModel, LedgerTxRowVM

_ASSETS_DIR: Path = Path(__file__).resolve().parent / "assets"
_THRESHOLD_AMOUNT_RE: re.Pattern[str] = re.compile(
    r"(?:USD|\$)\s*([0-9][0-9,]*(?:\.[0-9]+)?)|(?:>=|<=|>|<|floor|threshold|ctr)\s*\$?\s*([0-9][0-9,]*(?:\.[0-9]+)?)",
    re.IGNORECASE,
)


def _safe_rel_href(href: str) -> str:
    cleaned = href.strip()
    if cleaned.startswith("//") or cleaned.startswith("/\\") or "://" in cleaned:
        return "/"
    if cleaned.lower().startswith(("javascript:", "data:", "vbscript:")):
        return "/"
    return escape_html_text(cleaned)


def _read_asset_sri(filename: str) -> str:
    return compute_sri_sha384((_ASSETS_DIR / filename).read_text(encoding="utf-8"))


def _parse_decimal_safe(raw: str) -> Decimal:
    try:
        return Decimal(raw.replace(",", "").strip())
    except (InvalidOperation, AttributeError):
        return Decimal("0")


def _truncate_svg_label(text: str, max_len: int = 22) -> str:
    if len(text) <= max_len:
        return text
    return text[: max_len - 1] + "…"


def _format_duration_compact(delta_seconds: float) -> str:
    secs = max(0, int(round(delta_seconds)))
    if secs < 60:
        return f"{secs}s"
    mins, rem_s = divmod(secs, 60)
    if mins < 60:
        return f"{mins}m {rem_s:02d}s" if rem_s else f"{mins}m"
    hours, rem_m = divmod(mins, 60)
    if hours < 48:
        return f"{hours}h {rem_m:02d}m"
    days, rem_h = divmod(hours, 24)
    return f"{days}d {rem_h}h"


def _detect_statutory_floor(vm: InspectorViewModel, primary_ccy: str) -> tuple[Decimal | None, str]:
    """Derive a statutory floor reference (e.g. USD 10,000.00 31 CFR § 1010.311) strictly from pinned policy rules."""
    for rule in vm.panel_policy_matrix.rules:
        if rule.currency and rule.currency.upper() != primary_ccy.upper():
            continue
        rid_upper = rule.rule_id.upper()
        desc_upper = rule.description.upper()
        if "STRUCTURING" in rid_upper or "CTR" in rid_upper or "1010.311" in rule.citation:
            if primary_ccy.upper() == "USD":
                return Decimal("10000"), f"{primary_ccy} 10,000.00 ({rule.citation or rule.rule_id})"
        m = _THRESHOLD_AMOUNT_RE.search(rule.description)
        if m:
            raw_num = m.group(1) or m.group(2)
            if raw_num:
                val = _parse_decimal_safe(raw_num)
                if val > Decimal("0") and ("FLOOR" in rid_upper or "STRUCTURING" in desc_upper or rule.triggered):
                    return val, f"{primary_ccy} {decimal_string(val)} ({rule.rule_id})"
    return None, ""


def _render_bipartite_flow_svg(txs: tuple[LedgerTxRowVM, ...]) -> str:
    """Render deterministic 3-zone Entity/Account -> Counterparty conservation SVG (zero inline style)."""
    esc = escape_html_text
    if not txs:
        return (
            '<figure class="forensic-svg-card">'
            '<figcaption class="forensic-svg-head">'
            '<span class="forensic-svg-title">Directed Money-Flow Conservation Topology</span>'
            '<span class="panel-kicker">0 ledger legs</span>'
            "</figcaption>"
            '<svg class="forensic-svg" viewBox="0 0 560 120" role="img" aria-label="Empty ledger flow topology">'
            '<rect class="svg-canvas-bg" x="1" y="1" width="558" height="118"/>'
            '<text class="svg-axis-label" x="280" y="64" text-anchor="middle">'
            "No verified ledger transactions available for topology rendering."
            "</text></svg></figure>"
        )

    # Aggregate lanes deterministically by (src_acct, dst_acct, currency, scope_cls)
    lane_totals: dict[tuple[str, str, str, str], Decimal] = {}
    lane_tx_ids: dict[tuple[str, str, str, str], list[str]] = {}
    src_owners_map: dict[str, set[str]] = {}
    dst_owners_map: dict[str, set[str]] = {}
    src_outflow: dict[tuple[str, str], Decimal] = {}
    dst_inflow: dict[tuple[str, str], Decimal] = {}

    for tx in txs:
        src = tx.source_account_id or "EXT-SOURCE"
        dst = tx.target_account_id or "EXT-TARGET"
        ccy = tx.currency or "USD"
        scope_cls = (
            "ineligible"
            if not tx.eligible
            else ("cited" if tx.cited else "context")
        )
        net_val = _parse_decimal_safe(tx.net_amount)
        key = (src, dst, ccy, scope_cls)
        lane_totals[key] = exact_sum((lane_totals.get(key, Decimal("0")), net_val))
        lane_tx_ids.setdefault(key, []).append(tx.tx_id)
        src_owners_map.setdefault(src, set()).update(tx.source_owners)
        dst_owners_map.setdefault(dst, set()).update(tx.target_owners)
        src_outflow[(src, ccy)] = exact_sum((src_outflow.get((src, ccy), Decimal("0")), net_val))
        dst_inflow[(dst, ccy)] = exact_sum((dst_inflow.get((dst, ccy), Decimal("0")), net_val))

    sorted_lanes = sorted(
        lane_totals.items(),
        key=lambda kv: (-kv[1], kv[0][0], kv[0][1], kv[0][2], kv[0][3]),
    )
    visible_lanes = sorted_lanes[:12]
    hidden_lane_count = max(0, len(sorted_lanes) - len(visible_lanes))

    src_nodes = sorted({k[0] for k, _ in visible_lanes})
    dst_nodes = sorted({k[1] for k, _ in visible_lanes})
    max_nodes = max(len(src_nodes), len(dst_nodes), 1)
    row_h = 54
    top_pad = 32
    bottom_pad = 16
    svg_h = max(142, top_pad + max_nodes * row_h + bottom_pad)

    src_y: dict[str, int] = {
        node: top_pad + idx * row_h + 22 for idx, node in enumerate(src_nodes)
    }
    dst_y: dict[str, int] = {
        node: top_pad + idx * row_h + 22 for idx, node in enumerate(dst_nodes)
    }

    svg_parts: list[str] = [
        f'<svg class="forensic-svg" viewBox="0 0 560 {svg_h}" role="group" '
        'aria-labelledby="svg-flow-title svg-flow-desc">',
        '<title id="svg-flow-title">Directed Money-Flow Conservation Topology</title>',
        f'<desc id="svg-flow-desc">Deterministic bipartite conservation flow across {len(src_nodes)} source '
        f"account(s), {len(dst_nodes)} target account(s), and {len(txs)} ledger transaction(s).</desc>",
        f'<rect class="svg-canvas-bg" x="1" y="1" width="558" height="{svg_h - 2}"/>',
        '<text class="svg-col-header" x="16" y="19">SOURCE ACCOUNT (OWNERS_AT)</text>',
        '<text class="svg-col-header" x="280" y="19" text-anchor="middle">CONSERVED NET FLOW</text>',
        '<text class="svg-col-header" x="544" y="19" text-anchor="end">TARGET ACCOUNT (OWNERS_AT)</text>',
    ]

    # Draw directed lanes first so node cards sit crisp above endpoints
    for lane_idx, ((src, dst, ccy, scope_cls), amt) in enumerate(visible_lanes):
        y1 = src_y[src]
        y2 = dst_y[dst]
        # Slight vertical spread when multiple scope buckets share the same (src, dst) pair
        offset = (lane_idx % 3 - 1) * 5 if len(visible_lanes) > 1 and y1 == y2 else 0
        cy1 = y1 + offset
        cy2 = y2 + offset
        tids = lane_tx_ids[(src, dst, ccy, scope_cls)]
        primary_tid = tids[0]
        all_tids_csv = ",".join(tids)
        mid_x = 280
        mid_y = int((cy1 + cy2) / 2) - 6
        edge_title = (
            f"{src} -> {dst} | {ccy} {decimal_string(amt)} | {len(tids)} tx ({', '.join(tids[:4])}) | {scope_cls.upper()}"
        )
        stroke_dash = (
            ' stroke-dasharray="6 3"'
            if scope_cls == "context"
            else (' stroke-dasharray="2 2"' if scope_cls == "ineligible" else "")
        )
        svg_parts.append(
            f'<g class="svg-flow-edge svg-edge-{scope_cls} reverse-link-target" '
            f'data-tx-id="{esc(primary_tid)}" data-tx-ids="{esc(all_tids_csv)}">'
            f"<title>{esc(edge_title)}</title>"
            f'<path class="svg-edge-path" d="M 184 {cy1} C 244 {cy1}, 316 {cy2}, 372 {cy2}"{stroke_dash}/>'
            f'<polygon class="svg-edge-arrow" points="376,{cy2} 369,{cy2 - 4} 369,{cy2 + 4}"/>'
            f'<text class="svg-edge-label" x="{mid_x}" y="{mid_y}" text-anchor="middle">'
            f"{esc(ccy)} {esc(decimal_string(amt))} ({len(tids)} tx)</text>"
            "</g>"
        )

    # Source account cards
    for src in src_nodes:
        y = src_y[src]
        owners = ", ".join(sorted(src_owners_map.get(src, set()))) or "UNMAPPED"
        totals_txt = ", ".join(
            f"{c} {decimal_string(v)}" for (s, c), v in sorted(src_outflow.items()) if s == src
        )
        svg_parts.append(
            f'<g class="svg-node-card">'
            f"<title>{esc(src)} | owners: {esc(owners)} | outflow: {esc(totals_txt)}</title>"
            f'<rect class="svg-node-box" x="14" y="{y - 20}" width="170" height="42"/>'
            f'<text class="svg-node-id" x="22" y="{y - 5}">{esc(_truncate_svg_label(src, 21))}</text>'
            f'<text class="svg-node-sub" x="22" y="{y + 11}">{esc(_truncate_svg_label(owners, 24))}</text>'
            "</g>"
        )

    # Target account cards
    for dst in dst_nodes:
        y = dst_y[dst]
        owners = ", ".join(sorted(dst_owners_map.get(dst, set()))) or "UNMAPPED"
        totals_txt = ", ".join(
            f"{c} {decimal_string(v)}" for (d, c), v in sorted(dst_inflow.items()) if d == dst
        )
        svg_parts.append(
            f'<g class="svg-node-card">'
            f"<title>{esc(dst)} | owners: {esc(owners)} | inflow: {esc(totals_txt)}</title>"
            f'<rect class="svg-node-box svg-node-target" x="376" y="{y - 20}" width="170" height="42"/>'
            f'<text class="svg-node-id" x="384" y="{y - 5}">{esc(_truncate_svg_label(dst, 21))}</text>'
            f'<text class="svg-node-sub" x="384" y="{y + 11}">{esc(_truncate_svg_label(owners, 24))}</text>'
            "</g>"
        )

    extra_note = f" · +{hidden_lane_count} additional lane(s) in table" if hidden_lane_count else ""
    svg_parts.append("</svg>")

    lane_table_rows = "".join(
        "<tr>"
        f'<td class="mono">{esc(src)} -&gt; {esc(dst)}</td>'
        f'<td class="mono">{esc(scope_cls.upper())}</td>'
        f'<td class="num">{len(lane_tx_ids[(src, dst, ccy, scope_cls)])}</td>'
        f'<td class="num amount">{esc(ccy)} {esc(decimal_string(amt))}</td>'
        f'<td class="mono">{esc(", ".join(lane_tx_ids[(src, dst, ccy, scope_cls)][:6]))}'
        f'{"…" if len(lane_tx_ids[(src, dst, ccy, scope_cls)]) > 6 else ""}</td>'
        "</tr>"
        for (src, dst, ccy, scope_cls), amt in sorted_lanes
    )
    data_equiv_html = (
        '<details class="svg-data-equivalent">'
        f"<summary>Tabular data equivalent ({len(sorted_lanes)} flow lane(s), all lanes included)</summary>"
        '<div class="table-scroll">'
        '<table class="forensic-table" aria-label="Directed money-flow conservation lanes tabular equivalent">'
        '<thead><tr><th scope="col">Lane (Source -&gt; Target)</th><th scope="col">Scope</th>'
        '<th scope="col" class="num">Tx Count</th><th scope="col" class="num">Conserved Net</th>'
        '<th scope="col">Ledger TX IDs</th></tr></thead>'
        f"<tbody>{lane_table_rows}</tbody>"
        "</table></div></details>"
    )

    return (
        '<figure class="forensic-svg-card">'
        '<figcaption class="forensic-svg-head">'
        '<span class="forensic-svg-title">Directed Money-Flow Conservation Topology</span>'
        f'<span class="panel-kicker">{len(visible_lanes)} flow lane(s) · {len(txs)} ledger leg(s) · Click edge for reverse lineage</span>'
        "</figcaption>"
        + "".join(svg_parts)
        + '<div class="svg-legend mono">'
        + '<span><span class="legend-line-solid"></span> Cited Eligible</span>'
        + '<span><span class="legend-line-dashed"></span> Context / Excluded</span>'
        + f'<span><span class="legend-line-dotted"></span> Ineligible / Reversed{esc(extra_note)}</span>'
        + "</div>"
        + data_equiv_html
        + "</figure>"
    )


def _render_temporal_threshold_svg(vm: InspectorViewModel) -> str:
    """Render deterministic chronological UTC x Conserved Net Amount & SR 26-2 [80%, 100%) threshold micro-plot."""
    esc = escape_html_text
    txs = vm.panel_sql_ledger.transactions
    if not txs:
        return (
            '<figure class="forensic-svg-card">'
            '<figcaption class="forensic-svg-head">'
            '<span class="forensic-svg-title">Chronological Structuring &amp; Statutory-Floor Swimlane</span>'
            '<span class="panel-kicker">0 events</span>'
            "</figcaption>"
            '<svg class="forensic-svg" viewBox="0 0 560 120" role="img" aria-label="Empty chronological swimlane">'
            '<rect class="svg-canvas-bg" x="1" y="1" width="558" height="118"/>'
            '<text class="svg-axis-label" x="280" y="64" text-anchor="middle">'
            "No timestamped ledger events available for chronological analysis."
            "</text></svg></figure>"
        )

    # Pick primary currency by highest total net volume
    ccy_vol: dict[str, Decimal] = {}
    for tx in txs:
        c = tx.currency or "USD"
        ccy_vol[c] = exact_sum((ccy_vol.get(c, Decimal("0")), _parse_decimal_safe(tx.net_amount)))
    primary_ccy = sorted(ccy_vol.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]
    other_ccys = sorted(c for c in ccy_vol if c != primary_ccy)

    # Parse timestamps safely; fall back to ordinal positioning when tampered timestamps fail ISO-8601
    plotted: list[tuple[LedgerTxRowVM, Decimal, datetime | None]] = []
    for tx in txs:
        if (tx.currency or "USD") != primary_ccy:
            continue
        dt_obj: datetime | None = None
        try:
            dt_obj = parse_utc_timestamp(tx.event_at)
        except Exception:
            dt_obj = None
        plotted.append((tx, _parse_decimal_safe(tx.net_amount), dt_obj))
    if not plotted:
        plotted = [(txs[0], _parse_decimal_safe(txs[0].net_amount), None)]

    floor_val, floor_label = _detect_statutory_floor(vm, primary_ccy)
    max_tx_amt = max((amt for _, amt, _ in plotted), default=Decimal("1"))
    y_max = max(max_tx_amt, floor_val or Decimal("0"), Decimal("1"))
    # Add 14% headroom so top stems and threshold labels never clip
    y_ceiling = (y_max * Decimal("1.14")).quantize(Decimal("0.01"))
    if y_ceiling <= Decimal("0"):
        y_ceiling = Decimal("1")

    plot_l, plot_r = 82, 544
    plot_t, plot_b = 30, 146
    plot_w = plot_r - plot_l
    plot_h = plot_b - plot_t

    def _y_px(val: Decimal) -> int:
        clamped = max(Decimal("0"), min(val, y_ceiling))
        ratio = float(clamped / y_ceiling)
        return int(round(plot_b - ratio * plot_h))

    valid_dts = [dt for _, _, dt in plotted if dt is not None]
    use_time_axis = len(valid_dts) == len(plotted) and len(plotted) >= 2
    ordinal_fallback = len(valid_dts) != len(plotted)
    t_min_s = 0.0
    t_span_s = 1.0
    window_badge = f"{len(plotted)} event(s)"
    if use_time_axis:
        ts_vals = [dt.timestamp() for dt in valid_dts]
        t_min_s = min(ts_vals)
        t_max_s = max(ts_vals)
        t_span_s = max(t_max_s - t_min_s, 1.0)
        window_badge = f"Δt = {_format_duration_compact(t_max_s - t_min_s)} ({len(plotted)} {primary_ccy} legs)"
    elif ordinal_fallback:
        window_badge = f"[ORDINAL SEQUENCE — NON-PROPORTIONAL UTC AXIS] ({len(plotted)} {primary_ccy} leg(s))"
    elif valid_dts:
        window_badge = f"Single timestamp ({len(plotted)} {primary_ccy} leg)"

    near_miss_count = 0
    svg_parts: list[str] = [
        '<svg class="forensic-svg" viewBox="0 0 560 174" role="group" '
        'aria-labelledby="svg-time-title svg-time-desc">',
        '<title id="svg-time-title">Chronological Structuring and Statutory-Floor Swimlane</title>',
        f'<desc id="svg-time-desc">Chronological plot of {len(plotted)} {esc(primary_ccy)} ledger event(s) '
        f"comparing conserved net amounts against statutory threshold boundaries.</desc>",
        '<rect class="svg-canvas-bg" x="1" y="1" width="558" height="172"/>',
        f'<line class="svg-axis-line" x1="{plot_l}" y1="{plot_t}" x2="{plot_l}" y2="{plot_b}"/>',
        f'<line class="svg-axis-line" x1="{plot_l}" y1="{plot_b}" x2="{plot_r}" y2="{plot_b}"/>',
        f'<text class="svg-axis-label" x="{plot_l - 8}" y="{plot_b + 3}" text-anchor="end">0</text>',
        f'<text class="svg-axis-label" x="{plot_l - 8}" y="{plot_t + 5}" text-anchor="end">{esc(decimal_string(y_ceiling))}</text>',
    ]

    # Statutory floor & SR 26-2 [80%, 100%) near-miss band
    if floor_val is not None:
        y_floor = _y_px(floor_val)
        y_80 = _y_px(floor_val * Decimal("0.80"))
        band_h = max(2, y_80 - y_floor)
        short_floor = f"FLOOR {primary_ccy} {decimal_string(floor_val)} · [80%-100%) SR 26-2 Band"
        svg_parts.append(
            f'<rect class="svg-nearmiss-band" x="{plot_l + 1}" y="{y_floor}" '
            f'width="{plot_w - 2}" height="{band_h}"/>'
            f'<line class="svg-threshold-line" x1="{plot_l}" y1="{y_floor}" '
            f'x2="{plot_r}" y2="{y_floor}" stroke-dasharray="6 3"/>'
            f'<text class="svg-threshold-label" x="{plot_r - 2}" y="19" text-anchor="end">'
            f"{esc(short_floor)}</text>"
        )

    # Plot each event stem & non-color geometric marker
    n_pts = len(plotted)
    for idx, (tx, amt, dt_obj) in enumerate(plotted):
        if use_time_axis and dt_obj is not None:
            frac = (dt_obj.timestamp() - t_min_s) / t_span_s
            x_px = int(round(plot_l + 18 + frac * (plot_w - 36)))
        else:
            frac = 0.5 if n_pts == 1 else idx / (n_pts - 1)
            x_px = int(round(plot_l + 18 + frac * (plot_w - 36)))
        y_px = _y_px(amt)
        in_near_miss = (
            floor_val is not None
            and floor_val * Decimal("0.80") <= amt < floor_val
            and tx.eligible
        )
        if in_near_miss:
            near_miss_count += 1
        glyph_cls = (
            "svg-glyph-ineligible"
            if not tx.eligible
            else ("svg-glyph-cited" if tx.cited else "svg-glyph-context")
        )
        if not tx.eligible:
            marker = f'<polygon class="svg-glyph-marker" points="{x_px},{y_px - 6} {x_px + 6},{y_px} {x_px},{y_px + 6} {x_px - 6},{y_px}"/>'
        elif tx.cited:
            marker = f'<circle class="svg-glyph-marker" cx="{x_px}" cy="{y_px}" r="5"/>'
        else:
            marker = f'<rect class="svg-glyph-marker" x="{x_px - 5}" y="{y_px - 5}" width="10" height="10"/>'
        stem_dash = ' stroke-dasharray="2 2"' if not tx.eligible else (' stroke-dasharray="4 2"' if not tx.cited else "")
        tip = (
            f"{tx.tx_id} | {tx.event_at} | {tx.currency} {tx.net_amount} | "
            f"{'CITED' if tx.cited else 'CONTEXT'} | {'ELIGIBLE' if tx.eligible else 'INELIGIBLE'}"
        )
        svg_parts.append(
            f'<g id="{esc(make_safe_dom_id("svgtx", tx.tx_id))}" '
            f'class="svg-tx-glyph {glyph_cls} reverse-link-target" data-tx-id="{esc(tx.tx_id)}">'
            f"<title>{esc(tip)}</title>"
            f'<line class="svg-glyph-stem" x1="{x_px}" y1="{plot_b}" x2="{x_px}" y2="{y_px}"{stem_dash}/>'
            f"{marker}"
            "</g>"
        )

    # Start & end UTC labels (plus explicit non-proportional axis banner on malformed timestamps)
    first_ts = plotted[0][0].event_at[:19]
    last_ts = plotted[-1][0].event_at[:19]
    if ordinal_fallback:
        svg_parts.append(
            f'<text class="svg-scale-warning" x="{int((plot_l + plot_r) / 2)}" y="{plot_b + 16}" text-anchor="middle">'
            "ORDINAL INDEX (NON-UNIFORM / MALFORMED UTC)</text>"
        )
    else:
        svg_parts.append(
            f'<text class="svg-axis-label" x="{plot_l}" y="{plot_b + 16}">{esc(first_ts)}</text>'
            f'<text class="svg-axis-label" x="{plot_r}" y="{plot_b + 16}" text-anchor="end">{esc(last_ts)}</text>'
        )
    svg_parts.append("</svg>")

    timeline_table_rows = "".join(
        "<tr>"
        f'<td class="mono">{esc(tx.tx_id)}</td>'
        f'<td class="timestamp">{esc(tx.event_at)}</td>'
        f'<td class="num amount">{esc(primary_ccy)} {esc(decimal_string(amt))}</td>'
        f'<td class="mono">{"INELIGIBLE" if not tx.eligible else ("CITED" if tx.cited else "CONTEXT")}</td>'
        f'<td class="mono">{"IN_[80%,100%)_BAND" if (floor_val is not None and floor_val * Decimal("0.80") <= amt < floor_val and tx.eligible) else ("AT_OR_ABOVE_FLOOR" if (floor_val is not None and amt >= floor_val and tx.eligible) else "-")}</td>'
        "</tr>"
        for tx, amt, _ in plotted
    )
    timeline_equiv_html = (
        '<details class="svg-data-equivalent">'
        f"<summary>Tabular data equivalent ({len(plotted)} {esc(primary_ccy)} event(s)"
        f"{', ordinal fallback' if ordinal_fallback else ''})</summary>"
        '<div class="table-scroll">'
        '<table class="forensic-table" aria-label="Chronological structuring and statutory floor tabular equivalent">'
        '<thead><tr><th scope="col">TX ID</th><th scope="col">Event At (UTC)</th>'
        '<th scope="col" class="num">Conserved Net</th><th scope="col">Scope</th>'
        '<th scope="col">Threshold Band</th></tr></thead>'
        f"<tbody>{timeline_table_rows}</tbody>"
        "</table></div></details>"
    )

    extra_ccy_txt = f" · +{len(other_ccys)} other ccy in table" if other_ccys else ""
    nm_txt = f" · {near_miss_count} in [80%,100%) band" if near_miss_count else ""
    floor_meta = f" · {floor_label}" if floor_label else ""
    return (
        '<figure class="forensic-svg-card">'
        '<figcaption class="forensic-svg-head">'
        '<span class="forensic-svg-title">Chronological Structuring &amp; Statutory-Floor Swimlane</span>'
        f'<span class="panel-kicker">{esc(window_badge)}{esc(nm_txt)}{esc(floor_meta)}{esc(extra_ccy_txt)}</span>'
        "</figcaption>"
        + "".join(svg_parts)
        + '<div class="svg-legend mono">'
        + '<span><svg width="10" height="10" viewBox="0 0 10 10" aria-hidden="true"><circle class="legend-dot" cx="5" cy="5" r="4"/></svg> Cited Eligible</span>'
        + '<span><svg width="10" height="10" viewBox="0 0 10 10" aria-hidden="true"><rect class="legend-sq" x="1" y="1" width="8" height="8"/></svg> Context / Excluded</span>'
        + '<span><svg width="10" height="10" viewBox="0 0 10 10" aria-hidden="true"><polygon class="legend-dia" points="5,1 9,5 5,9 1,5"/></svg> Ineligible</span>'
        + "</div>"
        + timeline_equiv_html
        + "</figure>"
    )


def render_forensic_topology_and_timeline_svg(vm: InspectorViewModel) -> str:
    """Render both deterministic Tufte vector canvases side-by-side (100% No-JS, 0 inline styles)."""
    return (
        '<div class="forensic-visual-grid" role="region" '
        'aria-label="Forensic money-flow conservation topology and chronological threshold swimlane">\n'
        f"  {_render_bipartite_flow_svg(vm.panel_sql_ledger.transactions)}\n"
        f"  {_render_temporal_threshold_svg(vm)}\n"
        "</div>\n"
    )


# ---------------------------------------------------------------------------
# Cryptographic Revision Delta ViewModel & Dual-Surface Renderers (HTML + /md)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DigestDeltaRow:
    field_name: str
    base_value: str
    head_value: str
    preserved: bool
    expectation: str


@dataclass(frozen=True)
class HoleTransitionRow:
    hole_id: str
    hole_kind: str
    section: str
    base_state: str
    head_state: str
    resolved_by: str | None
    sod_status: str
    resolution_rationale: str | None


@dataclass(frozen=True)
class DiffToken:
    kind: str  # "equal" | "insert" | "delete"
    text: str


@dataclass(frozen=True)
class SectionDiffRow:
    section: str
    changed: bool
    tokens: tuple[DiffToken, ...]


@dataclass(frozen=True)
class RevisionDiffViewModel:
    """Single-source verified cryptographic delta comparing two sealed proof revisions (`base` -> `head`)."""

    base_target_id: str
    head_target_id: str
    case_id_base: str
    case_id_head: str
    base_revision: int
    head_revision: int
    base_verdict: str
    head_verdict: str
    lineage_linked: bool
    evidence_invariant_preserved: bool
    digest_deltas: tuple[DigestDeltaRow, ...]
    hole_transitions: tuple[HoleTransitionRow, ...]
    section_diffs: tuple[SectionDiffRow, ...]
    trusted_diff_commitment_sha256: str

    def to_public_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "schema_version": "argus.inspector.diff.v1",
            "base_target_id": self.base_target_id,
            "head_target_id": self.head_target_id,
            "case_id_base": self.case_id_base,
            "case_id_head": self.case_id_head,
            "base_revision": self.base_revision,
            "head_revision": self.head_revision,
            "base_verdict": self.base_verdict,
            "head_verdict": self.head_verdict,
            "lineage_linked": self.lineage_linked,
            "evidence_invariant_preserved": self.evidence_invariant_preserved,
            "trusted_diff_commitment_sha256": self.trusted_diff_commitment_sha256,
            "digest_deltas": [
                {
                    "field_name": r.field_name,
                    "base_value": r.base_value,
                    "head_value": r.head_value,
                    "preserved": r.preserved,
                    "expectation": r.expectation,
                }
                for r in self.digest_deltas
            ],
            "hole_transitions": [
                {
                    "hole_id": h.hole_id,
                    "hole_kind": h.hole_kind,
                    "section": h.section,
                    "base_state": h.base_state,
                    "head_state": h.head_state,
                    "resolved_by": h.resolved_by,
                    "sod_status": h.sod_status,
                    "resolution_rationale": h.resolution_rationale,
                }
                for h in self.hole_transitions
            ],
            "section_diffs": [
                {
                    "section": s.section,
                    "changed": s.changed,
                    "tokens": [{"kind": t.kind, "text": t.text} for t in s.tokens],
                }
                for s in self.section_diffs
            ],
        }
        assert_zero_privileged_material(payload, context="revision diff public dict")
        return payload


def _diff_words(base_text: str, head_text: str) -> tuple[bool, tuple[DiffToken, ...]]:
    if base_text == head_text:
        return False, (DiffToken("equal", head_text),) if head_text else ()
    b_words = re.findall(r"\S+\s*", base_text)
    h_words = re.findall(r"\S+\s*", head_text)
    matcher = difflib.SequenceMatcher(a=b_words, b=h_words, autojunk=False)
    out: list[DiffToken] = []
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            out.append(DiffToken("equal", "".join(b_words[i1:i2])))
        elif tag == "delete":
            out.append(DiffToken("delete", "".join(b_words[i1:i2])))
        elif tag == "insert":
            out.append(DiffToken("insert", "".join(h_words[j1:j2])))
        elif tag == "replace":
            out.append(DiffToken("delete", "".join(b_words[i1:i2])))
            out.append(DiffToken("insert", "".join(h_words[j1:j2])))
    return True, tuple(out)


def build_revision_diff_view_model(
    base_vm: InspectorViewModel,
    head_vm: InspectorViewModel,
    *,
    base_target_id: str | None = None,
    head_target_id: str | None = None,
) -> RevisionDiffViewModel:
    """Build a deterministic single-source cryptographic delta comparing two verified `InspectorViewModel`s."""
    b_p1, h_p1 = base_vm.panel_sql_ledger, head_vm.panel_sql_ledger
    b_p3, h_p3 = base_vm.panel_governance, head_vm.panel_governance
    b_p4, h_p4 = base_vm.panel_narrative_tour, head_vm.panel_narrative_tour
    b_p5, h_p5 = base_vm.panel_crypto_cose, head_vm.panel_crypto_cose

    b_totals = ", ".join(f"{k} {v}" for k, v in sorted(b_p4.computed_totals_by_currency.items())) or "NONE"
    h_totals = ", ".join(f"{k} {v}" for k, v in sorted(h_p4.computed_totals_by_currency.items())) or "NONE"
    b_tx_fp = canonical_digest(
        [[tx.tx_id, tx.gross_amount, tx.net_amount, tx.currency, tx.record_digest] for tx in b_p1.transactions]
    )
    h_tx_fp = canonical_digest(
        [[tx.tx_id, tx.gross_amount, tx.net_amount, tx.currency, tx.record_digest] for tx in h_p1.transactions]
    )

    invariant_specs: tuple[tuple[str, str, str], ...] = (
        ("Pinned Ledger Digest", b_p5.ledger_digest, h_p5.ledger_digest),
        ("Ledger Rows Fingerprint", b_tx_fp, h_tx_fp),
        ("Policy Pack Digest", b_p5.policy_digest or "NONE", h_p5.policy_digest or "NONE"),
        ("SQL Completeness Digest", b_p1.sql_proof_digest or "NONE", h_p1.sql_proof_digest or "NONE"),
        ("Settlement Anchor Digest", b_p1.settlement_anchor_digest or "NONE", h_p1.settlement_anchor_digest or "NONE"),
        ("Conserved Currency Totals", b_totals, h_totals),
        ("Subject Entity ID", b_p5.subject_id, h_p5.subject_id),
    )
    progression_specs: tuple[tuple[str, str, str], ...] = (
        ("Bundle ID (UUIDv7)", b_p5.bundle_id, h_p5.bundle_id),
        ("Revision Number", str(b_p5.revision_number), str(h_p5.revision_number)),
        ("Authoritative Verdict Lattice", base_vm.verdict, head_vm.verdict),
        ("MLRO Reviewer Approval", b_p5.reviewer_signature_status, h_p5.reviewer_signature_status),
        ("FinCEN SAR XML 2.0", b_p5.fincen_xml_status, h_p5.fincen_xml_status),
        ("Payload Digest", b_p5.payload_digest, h_p5.payload_digest),
    )

    deltas: list[DigestDeltaRow] = []
    either_tampered = base_vm.verdict == "TAMPERED_OR_FAILED" or head_vm.verdict == "TAMPERED_OR_FAILED"
    evidence_preserved = not either_tampered
    for name, bv, hv in invariant_specs:
        same = (bv == hv) and (not either_tampered)
        if not same:
            evidence_preserved = False
        deltas.append(DigestDeltaRow(name, bv, hv, same, "MUST_PRESERVE_EVIDENCE"))
    for name, bv, hv in progression_specs:
        deltas.append(DigestDeltaRow(name, bv, hv, bv == hv, "EXPECTED_ADVANCE"))

    # TypedHole transitions + Separation-of-Duties verification against base material_contributors
    base_contribs_norm = {c.strip().lower() for c in b_p3.material_contributors if c.strip()}
    base_holes = {h.hole_id: h for h in b_p3.typed_holes}
    head_holes = {h.hole_id: h for h in h_p3.typed_holes}
    hole_transitions: list[HoleTransitionRow] = []
    for hid in sorted(set(base_holes) | set(head_holes)):
        bh = base_holes.get(hid)
        hh = head_holes.get(hid)
        ref = hh or bh
        assert ref is not None
        b_state = "ABSENT" if bh is None else ("RESOLVED" if bh.is_resolved else f"OPEN ({bh.required_approver_role})")
        h_state = "ABSENT" if hh is None else ("RESOLVED" if hh.is_resolved else f"OPEN ({hh.required_approver_role})")
        resolver = hh.resolved_by if hh is not None else None
        if resolver:
            sod = "SOD_VIOLATION" if resolver.strip().lower() in base_contribs_norm else "SOD_DISJOINT_VERIFIED"
        else:
            sod = "N/A"
        hole_transitions.append(
            HoleTransitionRow(
                hole_id=hid,
                hole_kind=ref.hole_kind,
                section=ref.section,
                base_state=b_state,
                head_state=h_state,
                resolved_by=resolver,
                sod_status=sod,
                resolution_rationale=hh.resolution_rationale if hh is not None else None,
            )
        )

    # 5W+H section diffs
    b_secs = {s.section: s.raw_text for s in b_p4.sections}
    h_secs = {s.section: s.raw_text for s in h_p4.sections}
    ordered_secs: list[str] = [
        s for s in ("WHO", "WHAT", "WHEN", "WHERE", "WHY", "HOW") if s in b_secs or s in h_secs
    ]
    for extra_sec in sorted(set(b_secs) | set(h_secs)):
        if extra_sec not in ordered_secs:
            ordered_secs.append(extra_sec)
    sec_diffs: list[SectionDiffRow] = []
    for sec in ordered_secs:
        changed, toks = _diff_words(b_secs.get(sec, ""), h_secs.get(sec, ""))
        sec_diffs.append(SectionDiffRow(section=sec, changed=changed, tokens=toks))

    lineage_linked = bool(
        h_p5.supersedes_bundle_id == b_p5.bundle_id
        or b_p5.superseded_by_bundle_id == h_p5.bundle_id
    )
    commitment = canonical_digest(
        {
            "commitment_kind": "revision_diff",
            "base_bundle_id": b_p5.bundle_id,
            "head_bundle_id": h_p5.bundle_id,
            "base_verdict_commitment": base_vm.trusted_verdict_commitment_sha256,
            "head_verdict_commitment": head_vm.trusted_verdict_commitment_sha256,
            "evidence_invariant_preserved": evidence_preserved,
            "lineage_linked": lineage_linked,
        },
        domain=b"argus.inspector.verdict.v1",
    )
    return RevisionDiffViewModel(
        base_target_id=base_target_id or b_p5.bundle_id,
        head_target_id=head_target_id or h_p5.bundle_id,
        case_id_base=b_p5.case_id,
        case_id_head=h_p5.case_id,
        base_revision=b_p5.revision_number,
        head_revision=h_p5.revision_number,
        base_verdict=base_vm.verdict,
        head_verdict=head_vm.verdict,
        lineage_linked=lineage_linked,
        evidence_invariant_preserved=evidence_preserved,
        digest_deltas=tuple(deltas),
        hole_transitions=tuple(hole_transitions),
        section_diffs=tuple(sec_diffs),
        trusted_diff_commitment_sha256=commitment,
    )


def render_revision_diff_html(
    diff_vm: RevisionDiffViewModel,
    *,
    asset_prefix: str = "/inspector/assets",
    md_href: str | None = None,
) -> str:
    """Render the zero-script Swiss-Ledger Cryptographic Revision Delta Workpaper (`Rev N -> Rev M`)."""
    esc = escape_html_text
    css_href = _safe_rel_href(f"{asset_prefix.rstrip('/')}/inspector.css")
    css_sri = _read_asset_sri("inspector.css")

    either_tampered = (
        diff_vm.base_verdict == "TAMPERED_OR_FAILED" or diff_vm.head_verdict == "TAMPERED_OR_FAILED"
    )
    if either_tampered:
        banner_cls = "verdict-tampered"
        banner_token = f"[CRITICAL BREAK // TAMPERED REVISION DETECTED // REV {diff_vm.base_revision} -> REV {diff_vm.head_revision}]"
        guidance = (
            "At least one compared revision failed authoritative cryptographic or policy verification "
            "(TAMPERED_OR_FAILED). Evidence invariance CANNOT be attested over an untrusted or forged bundle."
        )
    elif diff_vm.evidence_invariant_preserved:
        banner_cls = "verdict-approved"
        banner_token = f"[EVIDENCE INVARIANT PRESERVED // REV {diff_vm.base_revision} -> REV {diff_vm.head_revision}]"
        guidance = (
            "Underlying ledger snapshot, BankPolicyPack digest, SQL/settlement certificates, conserved totals, "
            "and subject identity remained bit-identical across revision resealing."
        )
    else:
        banner_cls = "verdict-hole-open"
        banner_token = f"[UNDERLYING EVIDENCE MUTATED // REV {diff_vm.base_revision} -> REV {diff_vm.head_revision}]"
        guidance = (
            "One or more core evidentiary anchors (ledger, policy, totals, or subject) differ between these two "
            "bundles. Verify every changed anchor row below before relying on continuity."
        )

    delta_rows: list[str] = []
    for row in diff_vm.digest_deltas:
        if row.expectation == "MUST_PRESERVE_EVIDENCE":
            st_cls = "state-token state-ok" if row.preserved else "state-token state-fail"
            st_txt = "INVARIANT_PRESERVED" if row.preserved else "MUTATED"
        else:
            st_cls = "state-token state-neutral" if row.preserved else "state-token state-ok"
            st_txt = "UNCHANGED" if row.preserved else "PROGRESSED"
        delta_rows.append(
            "<tr>"
            f'<td class="mono">{esc(row.field_name)}</td>'
            f'<td class="mono digest-full">{esc(row.base_value)}</td>'
            f'<td class="mono digest-full">{esc(row.head_value)}</td>'
            f'<td><span class="{st_cls}">{esc(st_txt)}</span></td>'
            "</tr>"
        )

    hole_rows: list[str] = []
    for h in diff_vm.hole_transitions:
        sod_cls = (
            "state-token state-fail"
            if h.sod_status == "SOD_VIOLATION"
            else ("state-token state-ok" if h.sod_status == "SOD_DISJOINT_VERIFIED" else "state-token state-neutral")
        )
        hole_rows.append(
            "<tr>"
            f'<td class="mono">{esc(h.hole_id)} ({esc(h.section)})</td>'
            f'<td class="mono">{esc(h.base_state)} -&gt; {esc(h.head_state)}</td>'
            f'<td class="mono">{esc(h.resolved_by or "-")}</td>'
            f'<td><span class="{sod_cls}">{esc(h.sod_status)}</span></td>'
            f"<td>{esc(h.resolution_rationale or '-')}</td>"
            "</tr>"
        )
    if not hole_rows:
        hole_rows.append('<tr><td colspan="5" class="mono">Zero TypedHoles present in either revision.</td></tr>')

    sec_blocks: list[str] = []
    for sec in diff_vm.section_diffs:
        tok_html: list[str] = []
        for tok in sec.tokens:
            if tok.kind == "insert":
                tok_html.append(f'<ins class="diff-ins">[+] {esc(tok.text)}</ins>')
            elif tok.kind == "delete":
                tok_html.append(f'<del class="diff-del">[-] {esc(tok.text)}</del>')
            else:
                tok_html.append(esc(tok.text, allow_newlines=True))
        state_lbl = "CHANGED" if sec.changed else "IDENTICAL"
        st_cls = "state-token state-warn" if sec.changed else "state-token state-nominal"
        sec_blocks.append(
            '<section class="narrative-section">'
            f'<h3>{esc(sec.section)} <span class="{st_cls}">{state_lbl}</span></h3>'
            f'<p class="narrative-body">{"".join(tok_html) or "Not present."}</p>'
            "</section>"
        )

    md_tab = (
        f'<a class="case-tab case-tab-md" href="{_safe_rel_href(md_href)}">AGENT /MD DIFF</a>'
        if md_href
        else ""
    )

    invariance_kicker = (
        "Verified bit-invariance of ledger, policy, certificates &amp; totals across linked MLRO revision"
        if (diff_vm.evidence_invariant_preserved and diff_vm.lineage_linked)
        else (
            "Tampered revision detected — evidence invariance CANNOT be attested"
            if either_tampered
            else (
                "Unlinked comparison with preserved evidence anchors"
                if diff_vm.evidence_invariant_preserved
                else "Comparison across unlinked or mutated bundles — inspect every MUTATED anchor row below"
            )
        )
    )

    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '  <meta charset="utf-8">\n'
        '  <meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f'  <meta http-equiv="Content-Security-Policy" content="{esc(HTML_META_CSP)}">\n'
        f"  <title>argus-verify Revision Delta — {esc(diff_vm.case_id_base)} Rev {diff_vm.base_revision} -&gt; Rev {diff_vm.head_revision}</title>\n"
        f'  <link rel="stylesheet" href="{css_href}" integrity="{esc(css_sri)}">\n'
        "</head>\n"
        "<body>\n"
        '<a class="skip-link" href="#diff-workpaper">Skip to revision delta workpaper</a>\n'
        '<div class="page-shell">\n'
        '  <header class="masthead">\n'
        '    <div class="masthead-top">\n'
        "      <div>\n"
        "        <h1>ARGUS-VERIFY CRYPTOGRAPHIC REVISION DELTA WORKPAPER</h1>\n"
        f'        <p class="masthead-subtitle mono">Base: {esc(diff_vm.base_target_id)} (rev {diff_vm.base_revision}, {esc(diff_vm.base_verdict)}) -&gt; Head: {esc(diff_vm.head_target_id)} (rev {diff_vm.head_revision}, {esc(diff_vm.head_verdict)})</p>\n'
        "      </div>\n"
        f'      <div class="mono panel-kicker">Lineage Linked: {"YES" if diff_vm.lineage_linked else "UNLINKED_COMPARE"} · Zero Scripts · Zero Salts</div>\n'
        "    </div>\n"
        '    <nav class="case-switcher" aria-label="Revision delta navigation">\n'
        '      <span class="switcher-label">Compare:</span>\n'
        '      <a class="case-tab" href="/inspector">INDEX</a>\n'
        f'      <a class="case-tab" href="{_safe_rel_href(f"/inspector/{diff_vm.base_target_id}")}">OPEN BASE (REV {diff_vm.base_revision})</a>\n'
        f'      <a class="case-tab" href="{_safe_rel_href(f"/inspector/{diff_vm.head_target_id}")}">OPEN HEAD (REV {diff_vm.head_revision})</a>\n'
        f"      {md_tab}\n"
        "    </nav>\n"
        "  </header>\n"
        f'  <section id="verdict-banner" class="verdict-banner {banner_cls}" role="{"alert" if either_tampered else "status"}" aria-label="Evidence invariance verdict">\n'
        '    <div class="verdict-header">\n'
        f'      <span id="verdict-token" class="verdict-token">{esc(banner_token)}</span>\n'
        f'      <span class="verdict-meta">CaMeL Diff Commitment: {esc(diff_vm.trusted_diff_commitment_sha256[:16])}…</span>\n'
        "    </div>\n"
        f'    <p class="verdict-guidance">{esc(guidance)}</p>\n'
        "  </section>\n"
        '  <main id="diff-workpaper" class="bento-grid">\n'
        '    <section class="panel panel-span-12" aria-labelledby="h-diff-digests">\n'
        '      <div class="panel-head">\n'
        '        <h2 id="h-diff-digests">Cryptographic Evidence Invariance &amp; Governance Progression Matrix</h2>\n'
        f'        <span class="panel-kicker">{invariance_kicker}</span>\n'
        "      </div>\n"
        '      <div class="table-scroll">\n'
        '        <table class="forensic-table" aria-label="Cryptographic revision digest invariance comparison">\n'
        '          <thead><tr><th scope="col">Anchor / Dimension</th><th scope="col">Base Revision</th><th scope="col">Head Revision</th><th scope="col">Delta Status</th></tr></thead>\n'
        f"          <tbody>{''.join(delta_rows)}</tbody>\n"
        "        </table>\n"
        "      </div>\n"
        "    </section>\n"
        '    <section class="panel panel-span-12" aria-labelledby="h-diff-holes">\n'
        '      <div class="panel-head">\n'
        '        <h2 id="h-diff-holes">TypedHole &amp; Separation-of-Duties (SoD) Resolution Transitions</h2>\n'
        '        <span class="panel-kicker">Cross-checked against Base material_contributors</span>\n'
        "      </div>\n"
        '      <div class="table-scroll">\n'
        '        <table class="forensic-table" aria-label="TypedHole resolution and Separation-of-Duties transitions">\n'
        '          <thead><tr><th scope="col">Hole ID (Section)</th><th scope="col">State Transition</th><th scope="col">Resolved By</th><th scope="col">SoD Check</th><th scope="col">Resolution Rationale</th></tr></thead>\n'
        f"          <tbody>{''.join(hole_rows)}</tbody>\n"
        "        </table>\n"
        "      </div>\n"
        "    </section>\n"
        '    <section class="panel panel-span-12" aria-labelledby="h-diff-narrative">\n'
        '      <div class="panel-head">\n'
        '        <h2 id="h-diff-narrative">5W+H Narrative Prose Delta (Non-Color Geometric Word Diff)</h2>\n'
        '        <span class="panel-kicker">[+] underline = added in head · [-] strikethrough = removed from base</span>\n'
        "      </div>\n"
        '      <div class="narrative-sections">\n'
        f"        {''.join(sec_blocks)}\n"
        "      </div>\n"
        "    </section>\n"
        "  </main>\n"
        '  <footer class="workpaper-footer">\n'
        f'    <p class="mono">trusted_diff_commitment_sha256={esc(diff_vm.trusted_diff_commitment_sha256)} · 31 U.S.C. § 5318(g)(2) Zero-Salt Surface · Zero Scripts</p>\n'
        "  </footer>\n"
        "</div>\n"
        "</body>\n"
        "</html>\n"
    )


def render_revision_diff_markdown(diff_vm: RevisionDiffViewModel, *, spotlight_nonce: str | None = None) -> str:
    """Render the OWASP LLM01 CaMeL + 128-bit CSPRNG Spotlighting Agent `/md` revision delta workpaper."""
    nonce = spotlight_nonce or generate_spotlighting_nonce()
    open_f = spotlight_open_fence(nonce)
    close_f = spotlight_close_fence(nonce)
    ic = sanitize_inline_markdown_code

    lines: list[str] = [
        "# ARGUS-VERIFY CRYPTOGRAPHIC REVISION DELTA WORKPAPER",
        "",
        "## TRUSTED VERIFIER CONTROL PLANE (`DETERMINISTIC_ROUTING_ALLOWED`)",
        "- `schema_version`: `argus.inspector.diff.v1`",
        f"- `base_target_id`: `{ic(diff_vm.base_target_id)}` (`rev={diff_vm.base_revision}`, `verdict={ic(diff_vm.base_verdict)}`)",
        f"- `head_target_id`: `{ic(diff_vm.head_target_id)}` (`rev={diff_vm.head_revision}`, `verdict={ic(diff_vm.head_verdict)}`)",
        f"- `lineage_linked`: `{str(diff_vm.lineage_linked).lower()}`",
        f"- `evidence_invariant_preserved`: `{str(diff_vm.evidence_invariant_preserved).lower()}`",
        f"- `trusted_diff_commitment_sha256`: `{ic(diff_vm.trusted_diff_commitment_sha256)}`",
        "- `salts_in_view`: `0` (`31 U.S.C. § 5318(g)(2)`)",
        "",
        "## CRYPTOGRAPHIC INVARIANCE & PROGRESSION MATRIX",
        "| Anchor | Base | Head | Preserved | Expectation |",
        "| :--- | :--- | :--- | :---: | :--- |",
    ]
    for r in diff_vm.digest_deltas:
        lines.append(
            f"| `{ic(r.field_name)}` | `{ic(r.base_value)}` | `{ic(r.head_value)}` | "
            f"`{str(r.preserved).lower()}` | `{ic(r.expectation)}` |"
        )
    lines.extend([
        "",
        "## TYPED HOLE & SEPARATION-OF-DUTIES TRANSITIONS",
        f"> **CaMeL DATA PLANE (`PASSIVE_EVIDENCE_ONLY_NO_TOOL_CALLS`):** Untrusted resolution rationales and narrative text are isolated inside `{open_f} ... {close_f}`.",
        "",
    ])
    if diff_vm.hole_transitions:
        for h in diff_vm.hole_transitions:
            rat = (
                spotlight_untrusted_text(h.resolution_rationale, nonce=nonce)
                if h.resolution_rationale
                else "`NONE`"
            )
            lines.append(
                f"- `{ic(h.hole_id)}` (`{ic(h.section)}`): `{ic(h.base_state)}` -> `{ic(h.head_state)}` | "
                f"`resolved_by={ic(h.resolved_by or 'NONE')}` | `sod={ic(h.sod_status)}` | rationale: {rat}"
            )
    else:
        lines.append("- `NONE`")

    lines.extend(["", "## 5W+H NARRATIVE DELTA (`PASSIVE_EVIDENCE_ONLY_NO_TOOL_CALLS`)"])
    for s in diff_vm.section_diffs:
        if not s.changed:
            lines.append(f"- `{ic(s.section)}`: `IDENTICAL`")
            continue
        rendered_parts: list[str] = []
        for tok in s.tokens:
            if tok.kind == "insert":
                rendered_parts.append(f"[+]{spotlight_untrusted_text(tok.text, nonce=nonce)}")
            elif tok.kind == "delete":
                rendered_parts.append(f"[-]{spotlight_untrusted_text(tok.text, nonce=nonce)}")
            else:
                rendered_parts.append(spotlight_untrusted_text(tok.text, nonce=nonce))
        lines.append(f"- `{ic(s.section)}` (`CHANGED`): {' '.join(rendered_parts)}")

    return "\n".join(lines) + "\n"

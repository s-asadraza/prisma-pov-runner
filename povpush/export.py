"""Export a rendered plan to an Excel workbook (requires openpyxl)."""

from __future__ import annotations

import json
from pathlib import Path

try:
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
    from openpyxl.utils import get_column_letter
except ImportError as e:  # pragma: no cover
    raise SystemExit("Excel export needs openpyxl: pip install openpyxl") from e

F = "Arial"
HDR = PatternFill("solid", fgColor="1F3864")
HFONT = Font(name=F, bold=True, color="FFFFFF", size=10)
BODY = Font(name=F, size=10)
BOLD = Font(name=F, size=10, bold=True)
NOTE = Font(name=F, size=10, italic=True, color="595959")
thin = Side(style="thin", color="BFBFBF")
BRD = Border(left=thin, right=thin, top=thin, bottom=thin)
WRAP = Alignment(wrap_text=True, vertical="top")
FILL = {"deny": "F8D7DA", "drop": "F8D7DA", "block": "F8D7DA", "allow": "D4EDDA", "enable": "D4EDDA",
        "decrypt": "D1ECF1", "no-decrypt": "FFF3CD", "continue": "FFF3CD", "prompt": "FFF3CD",
        "alert": "E2E3E5", "disable": "E2E3E5"}
RULEBASE = {"pab_signin_rule": "Sign-in", "pab_access_rule": "Access & Data Control",
            "pab_security_rule": "Browser Security", "pab_customization_rule": "Browser Customization"}


def _j(v):
    if v is None:
        return ""
    if isinstance(v, list):
        return "\n".join(_j(x) if isinstance(x, (dict, list)) else str(x) for x in v)
    if isinstance(v, dict):
        return json.dumps(v)
    return str(v)


def _flat(d: dict, prefix="") -> str:
    parts = []
    for k, v in d.items():
        if isinstance(v, dict):
            parts.append(_flat(v, f"{prefix}{k}."))
        else:
            parts.append(f"{prefix}{k}={_j(v) if not isinstance(v, list) else ', '.join(map(_short, v))}")
    return "; ".join(p for p in parts if p)


def _short(v):
    return json.dumps(v) if isinstance(v, dict) else str(v)


def _sheet(wb, title, headers, rows, widths, action_col=None, note=None):
    ws = wb.create_sheet(title)
    r0 = 1
    if note:
        ws.cell(1, 1, note).font = NOTE
        r0 = 3
    for c, h in enumerate(headers, 1):
        cell = ws.cell(r0, c, h)
        cell.font, cell.fill, cell.alignment, cell.border = HFONT, HDR, WRAP, BRD
    for i, row in enumerate(rows, r0 + 1):
        for c, v in enumerate(row, 1):
            cell = ws.cell(i, c, v)
            cell.font, cell.alignment, cell.border = BODY, WRAP, BRD
        if action_col is not None:
            a = str(row[action_col]).lower()
            if a in FILL:
                ws.cell(i, action_col + 1).fill = PatternFill("solid", fgColor=FILL[a])
                ws.cell(i, action_col + 1).font = BOLD
    for c, w in enumerate(widths, 1):
        ws.column_dimensions[get_column_letter(c)].width = w
    ws.freeze_panes = ws.cell(r0 + 1, 3 if len(headers) > 3 else 2)
    if rows:
        ws.auto_filter.ref = f"A{r0}:{get_column_letter(len(headers))}{r0 + len(rows)}"
    return ws


def _overview(ws, title, subtitle, cases, order, count_cols):
    ws["A1"] = title
    ws["A1"].font = Font(name=F, size=14, bold=True, color="1F3864")
    ws["A2"] = subtitle
    ws["A2"].font = NOTE
    hdr = ["Pack", "Title"] + [c[0] for c in count_cols] + ["Prerequisites"]
    for c, h in enumerate(hdr, 1):
        cell = ws.cell(4, c, h)
        cell.font, cell.fill, cell.alignment, cell.border = HFONT, HDR, WRAP, BRD
    r = 5
    for k in order:
        uc = cases[k]
        vals = [k, uc.title] + [f"=COUNTIF('{sheet}'!${col}:${col},A{r})" for _, sheet, col in count_cols]
        vals.append("\n".join(uc.prerequisites) or "-")
        for c, v in enumerate(vals, 1):
            cell = ws.cell(r, c, v)
            cell.font, cell.alignment, cell.border = BODY, WRAP, BRD
        r += 1
    ws.cell(r, 1, "Total").font = BOLD
    for i in range(len(count_cols)):
        L = get_column_letter(3 + i)
        cell = ws.cell(r, 3 + i, f"=SUM({L}5:{L}{r - 1})")
        cell.font, cell.border = BOLD, BRD
    for c, w in enumerate([18, 44] + [14] * len(count_cols) + [70], 1):
        ws.column_dimensions[get_column_letter(c)].width = w


def _variables(wb, cases, variables):
    used: dict[str, list[str]] = {}
    for k, uc in cases.items():
        for v in uc.variables:
            used.setdefault(v, []).append(k)
    rows = [[k, "(omitted)" if variables.get(k) == "__omit__" else _j(variables.get(k)),
             ", ".join(used.get(k, ["global"]))] for k in sorted(variables)]
    _sheet(wb, "Variables", ["Variable", "Value used", "Defined in pack"], rows, [26, 60, 30],
           note="Override with --var key=value, the GUI, or variables: in tenants.yaml.")


# --------------------------------------------------------------------------- Prisma Access
def _access(wb, cases, order, variables, plan):
    sec = [p for p in plan if p.kind == "security_rule"]
    rows = []
    for i, p in enumerate(sec, 1):
        b = p.body
        rows.append([i, b["name"], p.usecase, b["action"], _j(b.get("from")), _j(b.get("source")),
                     _j(b.get("source_user")), _j(b.get("source_hip", ["any"])), _j(b.get("to")),
                     _j(b.get("destination")), _j(b.get("application")), _j(b.get("service")),
                     _j(b.get("category")), _j((b.get("profile_setting") or {}).get("group", ["none"])),
                     "Yes" if b.get("log_end") else "No", _j(b.get("tag")), b.get("description", "")])
    _sheet(wb, "Security Rules",
           ["#", "Rule name", "Pack", "Action", "From zone", "Source", "Source user", "Source HIP", "To zone",
            "Destination", "Application", "Service", "URL category", "Profile group", "Log at end", "Tags",
            "Description"],
           rows, [5, 32, 16, 9, 9, 9, 12, 16, 9, 28, 26, 18, 26, 24, 8, 16, 42], action_col=3,
           note="Final top-to-bottom order in the pre-rulebase after apply.")

    dec = [p for p in plan if p.kind == "decryption_rule"]
    rows = [[i, p.body["name"], p.usecase, p.body["action"], "SSL Forward Proxy", _j(p.body.get("source_user")),
             _j(p.body.get("category")), p.body.get("profile"), p.body.get("description", "")]
            for i, p in enumerate(dec, 1)]
    _sheet(wb, "Decryption Rules", ["#", "Rule name", "Pack", "Action", "Type", "Source user", "URL category",
                                    "Decryption profile", "Description"],
           rows, [5, 28, 13, 12, 18, 12, 28, 18, 44], action_col=3)

    comps = ["spyware", "vulnerability", "virus_and_wildfire_analysis", "file_blocking", "dns_security",
             "url_filtering", "data_filtering"]
    rows = [[p.body["name"], p.usecase] + [_j(p.body.get(c, ["-"])) for c in comps]
            for p in plan if p.kind == "profile_group"]
    _sheet(wb, "Profile Groups", ["Profile group", "Pack", "Anti-Spyware", "Vulnerability", "AV / WildFire",
                                  "File Blocking", "DNS Security", "URL Filtering", "Data Filtering (E-DLP)"],
           rows, [26, 13, 15, 15, 15, 14, 14, 24, 22])

    rows = []
    for p in [p for p in plan if p.kind == "url_access_profile"]:
        for act in ("block", "continue", "alert", "allow"):
            for cat in p.body.get(act, []):
                rows.append([p.body["name"], cat, act,
                             "Custom" if str(cat).startswith(str(variables.get("prefix"))) else "PAN-DB"])
    _sheet(wb, "URL Filtering", ["URL filtering profile", "Category", "Action", "Category type"], rows,
           [26, 34, 11, 13], action_col=2, note="Categories not listed are allowed without logging.")

    rows = []
    for p in plan:
        if p.kind in ("security_rule", "decryption_rule", "profile_group", "url_access_profile"):
            continue
        b = p.body
        if p.kind == "tag":
            val = f"Color: {b.get('color')}"
        elif p.kind == "url_category":
            val = _j(b.get("list"))
        elif p.kind == "address":
            val = b.get("ip_netmask")
        elif p.kind == "address_group":
            val = _j(b.get("static"))
        else:
            val = _flat({k: v for k, v in b.items() if k not in ("name", "description")})
        rows.append([b["name"], p.kind.replace("_", " ").title(), p.usecase, val,
                     b.get("description", b.get("comments", ""))])
    _sheet(wb, "Objects", ["Name", "Type", "Pack", "Value / members", "Description"], rows, [28, 18, 16, 40, 44])
    return [("Security rules", "Security Rules", "C"), ("Decryption rules", "Decryption Rules", "C")]


# --------------------------------------------------------------------------- Prisma Browser
def _apps_label(b, appnames):
    apps = b.get("applications") or {}
    parts = []
    for seg, v in apps.items():
        if v.get("accessMode") == "specific":
            from .engine import target_labels
            parts.append(", ".join(target_labels(v.get("specific") or {})))
        else:
            parts.append(f"{seg}: {v.get('accessMode')}")
    return "\n".join(parts) or "-"


def _scope_label(scope):
    if not scope:
        return "Everyone"
    if scope.get("users", {}).get("isAny"):
        return "All users"
    return _flat(scope)


def _browser(wb, cases, order, variables, plan):
    apps = [p for p in plan if p.kind == "pab_custom_app"]
    rows = [[p.body["name"], p.usecase, _j(p.body.get("urls")), p.body.get("description", "")] for p in apps]
    _sheet(wb, "Demo Apps", ["Custom application", "Pack", "URLs", "Purpose"], rows, [30, 12, 34, 60],
           note="Created in Prisma Browser > Applications. Rules target them by name; IDs are filled in at apply.")

    long_rows = []
    for kind, title in RULEBASE.items():
        rules = [p for p in plan if p.kind == kind]
        if not rules:
            continue
        rows = []
        for i, p in enumerate(rules, 1):
            b = p.body
            if kind == "pab_signin_rule":
                action, controls = b.get("action"), "-"
            elif kind == "pab_access_rule":
                action = (b.get("access") or {}).get("action")
                ctl = {}
                ctl.update(b.get("dataControls") or {})
                ctl.update(b.get("loginControls") or {})
                if b.get("dlp"):
                    ctl["dlp"] = b["dlp"]
                if (b.get("access") or {}).get("userPrompt"):
                    ctl["userPrompt"] = b["access"]["userPrompt"]
                controls = "\n".join(f"{k}: {_flat(v) if isinstance(v, dict) else v}" for k, v in ctl.items())
                for k, v in ctl.items():
                    long_rows.append([title, b["name"], k, _flat(v) if isinstance(v, dict) else str(v)])
            else:
                action = "enforce"
                controls = "\n".join(f"{k}: {_flat(v)}" for k, v in (b.get("controls") or {}).items())
                for k, v in (b.get("controls") or {}).items():
                    long_rows.append([title, b["name"], k, _flat(v)])
            row = [i, b["name"], p.usecase, b.get("mode"), _scope_label(b.get("scope"))]
            if kind == "pab_access_rule":
                row.append(_apps_label(b, None))
            row += [action, controls, b.get("description", "")]
            rows.append(row)
        headers = ["#", "Rule name", "Pack", "Mode", "Scope"]
        widths = [5, 34, 12, 8, 14]
        if kind == "pab_access_rule":
            headers.append("Applications")
            widths.append(28)
        headers += ["Action", "Controls", "Description"]
        widths += [10, 60, 44]
        _sheet(wb, title[:31], headers, rows, widths, action_col=len(headers) - 3,
               note=f"Prisma Browser > Policy > Rules > {title}. Created in this order and published from the draft.")
    _sheet(wb, "All Controls", ["Rulebase", "Rule", "Control", "Setting"], long_rows, [22, 36, 30, 70],
           note="One row per control - use as the POV test checklist (filter by rulebase or control).")
    return [("Sign-in", "Sign-in", "C"), ("Access & Data", "Access & Data Control", "C"),
            ("Security", "Browser Security", "C"),
            ("Customization", "Browser Customization", "C"), ("Demo apps", "Demo Apps", "B")]


def _edlp(wb, cases, order, variables, plan):
    rows = []
    for i, p in enumerate((p for p in plan if p.kind == "edlp_policy"), 1):
        b = p.body
        rows.append([i, b["name"], p.usecase, b.get("rule_type", "").replace("_", " "), b.get("peripheral", ""),
                     str(b.get("action", "")).lower(), _j(b.get("users") or ["any"]), _j(b.get("platforms")),
                     str(b.get("data_profile_id") or "-"), b.get("notification") or "-", b.get("description", "")])
    _sheet(wb, "Endpoint DLP Rules",
           ["#", "Rule name", "Pack", "Type", "Peripheral", "Action", "Users", "Platforms", "DLP data profile",
            "Notification template", "Description"],
           rows, [5, 34, 18, 16, 14, 8, 18, 16, 16, 22, 50], action_col=5,
           note="Evaluation order (peripheral control first). Push to the agents in SCM: Endpoint DLP Policy > Push Policies.")
    return [("Endpoint DLP rules", "Endpoint DLP Rules", "B")]


def _checklist(wb, cases, order, variables):
    from .engine import render
    rows = []
    for k in order:
        for c in cases[k].checklist:
            c = render(c, variables)
            rows.append([len(rows) + 1, cases[k].title, c.get("title", ""), c.get("where", ""),
                         "\n".join(f"- {x}" for x in c.get("settings") or []), ""])
    if rows:
        _sheet(wb, "Manual Steps", ["#", "Pack", "Step", "Where in SCM", "Settings", "Done"], rows,
               [5, 34, 40, 46, 90, 8], note="No public API for these - configure by hand in SCM, in this order.")
        ws = wb["Manual Steps"]
        for row in ws.iter_rows(min_row=4):
            for cell in row:
                cell.alignment = cell.alignment.copy(wrap_text=True, vertical="top")


def export_xlsx(product_key, product_name, cases, order, variables, plan, path: Path) -> Path:
    wb = Workbook()
    ov = wb.active
    ov.title = "Overview"
    builder = {"access": _access, "adem": _access, "browser": _browser, "edlp": _edlp}[product_key]
    counts = builder(wb, cases, order, variables, plan)
    _checklist(wb, cases, order, variables)
    _overview(ov, f"{product_name} POV - Sample Policy",
              f"Rendered from the packs with prefix '{variables.get('prefix')}'. Counts are formulas over the other tabs.",
              cases, order, counts)
    _variables(wb, cases, variables)
    path.parent.mkdir(parents=True, exist_ok=True)
    wb.save(path)
    return path


def _rich_cell(text):
    """Demo text -> cell value: new lines kept, `commands` in a monospace font, **notes** bold and amber."""
    import re
    text = str(text or "")
    if "`" not in text and "**" not in text:
        return text
    from openpyxl.cell.rich_text import CellRichText, TextBlock
    from openpyxl.cell.text import InlineFont
    parts = []
    for chunk in re.split(r"(`[^`]+`|\*\*[^*]+\*\*)", text):
        if not chunk:
            continue
        if chunk.startswith("`"):
            parts.append(TextBlock(InlineFont(rFont="Consolas", sz=10, color="1D2433"), chunk[1:-1]))
        elif chunk.startswith("**"):
            parts.append(TextBlock(InlineFont(rFont="Arial", sz=10, b=True, color="9A5B00"), chunk[2:-2]))
        else:
            parts.append(TextBlock(InlineFont(rFont="Arial", sz=10), chunk))
    return CellRichText(*parts)


def demo_workbook(title: str, tables: list[dict]) -> bytes:
    """Demo script tables -> .xlsx bytes, one sheet per table, policy-group rows shaded.
    tables: [{"title": str, "columns": [str], "rows": [{"section": str} | {"cells": [str]}]}]"""
    import io
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Border, Font, PatternFill, Side

    wb = Workbook()
    wb.remove(wb.active)
    thin = Side(style="thin", color="D0D5DD")
    head_fill, sec_fill = PatternFill("solid", fgColor="1D2433"), PatternFill("solid", fgColor="FDE1D8")
    widths = [30, 55, 50, 50]
    for t in tables:
        name = "".join(ch for ch in (t.get("title") or "Demo") if ch not in '[]:*?/\\')[:31] or "Demo"
        ws = wb.create_sheet(name)
        ws.append([title])
        ws["A1"].font = Font(name="Arial", bold=True, size=13)
        ws.append([])
        cols = t.get("columns") or []
        ws.append(cols)
        for c in ws[3]:
            c.font, c.fill = Font(name="Arial", bold=True, color="FFFFFF"), head_fill
            c.alignment = Alignment(vertical="center", wrap_text=True)
        for r in t.get("rows") or []:
            if "section" in r:
                ws.append([r["section"]])
                row = ws.max_row
                ws.merge_cells(start_row=row, start_column=1, end_row=row, end_column=max(1, len(cols)))
                cell = ws.cell(row=row, column=1)
                cell.font, cell.fill = Font(name="Arial", bold=True, color="B93815"), sec_fill
            else:
                ws.append([_rich_cell(x) for x in r.get("cells") or []])
                diff = set(r.get("diff") or [])
                for i, c in enumerate(ws[ws.max_row]):
                    c.font = (Font(name="Arial", size=10, bold=True, color="B93815") if i in diff
                              else Font(name="Arial", size=10))
                    c.alignment = Alignment(vertical="top", wrap_text=True)
                    c.border = Border(bottom=thin)
                if 0 not in diff:
                    ws.cell(row=ws.max_row, column=1).font = Font(name="Arial", size=10, bold=True)
        for i, w in enumerate(widths[:len(cols)], 1):
            ws.column_dimensions[chr(64 + i)].width = w
        ws.freeze_panes = "A4"
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


# ---------------------------------------------------------------- Word: test results
# Built as raw WordprocessingML (no extra dependency). Landscape A4, Arial 10, clickable
# Pass / Fail / N/A check boxes, a notes column, summary and sign-off.
_W = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" ' \
     'xmlns:w14="http://schemas.microsoft.com/office/word/2010/wordml" ' \
     'xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006" mc:Ignorable="w14"'


def _x(s):
    from xml.sax.saxutils import escape
    import re
    return escape(re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", str(s)))


def _runs(text, bold=False, color=None, size=20):
    """Demo text -> runs: new lines kept, `commands` in Consolas, **notes** bold amber."""
    import re
    out = []
    for chunk in re.split(r"(`[^`]+`|\*\*[^*]+\*\*)", str(text or "")):
        if not chunk:
            continue
        font, b, c, t = "Arial", bold, color, chunk
        if chunk.startswith("`") and chunk.endswith("`") and len(chunk) > 1:
            font, t = "Consolas", chunk[1:-1]
        elif chunk.startswith("**") and chunk.endswith("**") and len(chunk) > 3:
            b, c, t = True, "9A5B00", chunk[2:-2]
        col = '<w:color w:val="%s"/>' % c if c else ""
        rpr = (f'<w:rPr><w:rFonts w:ascii="{font}" w:hAnsi="{font}" w:cs="{font}"/>{"<w:b/>" if b else ""}'
               f'{col}<w:sz w:val="{size}"/></w:rPr>')
        lines = t.split("\n")
        body = '<w:br/>'.join(f'<w:t xml:space="preserve">{_x(ln)}</w:t>' for ln in lines)
        out.append(f"<w:r>{rpr}{body}</w:r>")
    return "".join(out)


def _p(text="", bold=False, color=None, size=20, after=60, style=None, keep=False):
    sty = '<w:pStyle w:val="%s"/>' % style if style else ""
    ppr = (f'<w:pPr>{sty}{"<w:keepNext/>" if keep else ""}'
           f'<w:spacing w:before="0" w:after="{after}"/></w:pPr>')
    return f"<w:p>{ppr}{_runs(text, bold, color, size)}</w:p>"


def _box(label):
    return ('<w:sdt><w:sdtPr><w14:checkbox><w14:checked w14:val="0"/>'
            '<w14:checkedState w14:val="2612" w14:font="MS Gothic"/><w14:uncheckedState w14:val="2610" w14:font="MS Gothic"/>'
            '</w14:checkbox></w:sdtPr><w:sdtContent><w:r><w:rPr><w:rFonts w:ascii="MS Gothic" w:eastAsia="MS Gothic" '
            'w:hAnsi="MS Gothic"/><w:sz w:val="20"/></w:rPr><w:t>☐</w:t></w:r></w:sdtContent></w:sdt>'
            f'<w:r><w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial"/><w:sz w:val="20"/></w:rPr>'
            f'<w:t xml:space="preserve"> {label}</w:t></w:r>')


def _cell(width, content, fill=None, span=1):
    gs = '<w:gridSpan w:val="%d"/>' % span if span > 1 else ""
    shd = '<w:shd w:val="clear" w:color="auto" w:fill="%s"/>' % fill if fill else ""
    tcpr = f'<w:tcPr><w:tcW w:w="{width}" w:type="dxa"/>{gs}{shd}</w:tcPr>'
    return f"<w:tc>{tcpr}{content or '<w:p/>'}</w:tc>"


def _table(widths, rows):
    grid = "".join(f'<w:gridCol w:w="{w}"/>' for w in widths)
    b = '<w:{0} w:val="single" w:sz="4" w:space="0" w:color="D0D5DD"/>'
    borders = "".join(b.format(s) for s in ("top", "left", "bottom", "right", "insideH", "insideV"))
    return (f'<w:tbl><w:tblPr><w:tblW w:w="{sum(widths)}" w:type="dxa"/><w:tblBorders>{borders}</w:tblBorders>'
            f'<w:tblLayout w:type="fixed"/><w:tblCellMar><w:top w:w="60" w:type="dxa"/><w:left w:w="100" w:type="dxa"/>'
            f'<w:bottom w:w="60" w:type="dxa"/><w:right w:w="100" w:type="dxa"/></w:tblCellMar></w:tblPr>'
            f'<w:tblGrid>{grid}</w:tblGrid>{"".join(rows)}</w:tbl>{_p(after=120)}')


def _tr(cells, header=False):
    trpr = '<w:trPr><w:cantSplit/>' + ('<w:tblHeader/>' if header else '') + '</w:trPr>'
    return f"<w:tr>{trpr}{''.join(cells)}</w:tr>"


def demo_results_docx(title: str, tenant: str, prereqs: list[dict], tables: list[dict]) -> bytes:
    """Demo script -> Word test-results document.
    prereqs: [{"title": str, "items": [str]}]; tables: as demo_workbook (rows: {"section"} or {"cells", "diff"})."""
    import datetime
    import io
    import zipfile
    W = 16838 - 2 * 851              # A4 landscape width minus 15 mm margins (DXA)
    head, sec, dark = "1D2433", "FDE1D8", "B93815"
    body = [_p(title, bold=True, size=32, after=120),
            _table([3200, W - 3200], [_tr([_cell(3200, _p(k, bold=True)), _cell(W - 3200, _p(v))]) for k, v in (
                ("Customer", ""), ("Tenant", tenant), ("Test date", ""), ("Tested by", ""),
                ("Palo Alto Networks contact", ""), ("Report date", datetime.date.today().isoformat()))])]
    total = sum(1 for t in tables for r in (t.get("rows") or []) if "cells" in r)
    body += [_p("Summary", bold=True, size=26, after=80, keep=True),
             _table([W // 4] * 4, [_tr([_cell(W // 4, _p(h, bold=True, color="FFFFFF"), head)
                                        for h in ("Tests", "Passed", "Failed", "Not tested / N/A")], True),
                                   _tr([_cell(W // 4, _p(str(total))), _cell(W // 4, ""), _cell(W // 4, ""), _cell(W // 4, "")])])]
    if prereqs:
        body.append(_p("Before the tests", bold=True, size=26, after=80, keep=True))
        for pr in prereqs:
            body.append(_p(pr.get("title") or "", bold=True, after=40, keep=True))
            body += [_p("•  " + str(x), after=40) for x in pr.get("items") or []]
        body.append(_p(after=120))
    widths = [500, 2600, 4200, 3400, 1500]
    widths.append(W - sum(widths))
    n = 0
    for t in tables:
        cols = t.get("columns") or []
        ext = len(cols) > 3 and "Extension" in cols[3]
        body.append(_p(t.get("title") or "Tests", bold=True, size=26, after=80, keep=True))
        rows = [_tr([_cell(w, _p(h, bold=True, color="FFFFFF"), head) for w, h in zip(
            widths, ["#", "Test", "How", "Expected behavior", "Result", "Notes / evidence"])], True)]
        for r in t.get("rows") or []:
            if "section" in r:
                rows.append(_tr([_cell(W, _p(r["section"], bold=True, color=dark, after=0, keep=True), sec, span=len(widths))]))
                continue
            c = list(r.get("cells") or []) + ["", "", "", ""]
            n += 1
            expect = c[2]
            if ext and 3 in (r.get("diff") or []) and c[3] and not any(x in c[3].lower() for x in ("not covered", "not applicable")):
                expect += "\n**Prisma Browser Extension:** " + c[3]
            if not ext and c[3]:
                expect += "\nWhere to look: " + c[3]
            result = "".join(f'<w:p><w:pPr><w:spacing w:before="0" w:after="40"/></w:pPr>{_box(x)}</w:p>' for x in ("Pass", "Fail", "N/A"))
            rows.append(_tr([_cell(widths[0], _p(str(n))), _cell(widths[1], _p(c[0], bold=True)), _cell(widths[2], _p(c[1])),
                             _cell(widths[3], _p(expect)), _cell(widths[4], result), _cell(widths[5], "")]))
        body.append(_table(widths, rows))
    half = W // 2
    body += [_p("Sign-off", bold=True, size=26, after=80, keep=True),
             _table([half, W - half], [_tr([_cell(half, _p("Customer", bold=True, color="FFFFFF", keep=True), head),
                                            _cell(W - half, _p("Palo Alto Networks", bold=True, color="FFFFFF", keep=True), head)], True)]
                    + [_tr([_cell(half, _p(k, keep=k != "Date:")), _cell(W - half, _p(k, keep=k != "Date:"))])
                       for k in ("Name:", "Role:", "Signature:", "Date:")])]
    doc = (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document {_W}><w:body>{"".join(body)}'
           '<w:sectPr><w:pgSz w:w="16838" w:h="11906" w:orient="landscape"/>'
           '<w:pgMar w:top="851" w:right="851" w:bottom="851" w:left="851" w:header="425" w:footer="425" w:gutter="0"/>'
           '</w:sectPr></w:body></w:document>')
    styles = (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:styles {_W}><w:docDefaults><w:rPrDefault><w:rPr>'
              '<w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:eastAsia="Arial" w:cs="Arial"/><w:sz w:val="20"/><w:szCs w:val="20"/>'
              '</w:rPr></w:rPrDefault><w:pPrDefault><w:pPr><w:spacing w:after="60" w:line="252" w:lineRule="auto"/></w:pPr>'
              '</w:pPrDefault></w:docDefaults><w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/>'
              '</w:style></w:styles>')
    ct = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
          '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
          '<Default Extension="xml" ContentType="application/xml"/>'
          '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
          '<Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>'
          '<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/></Types>')
    rels = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
            '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>'
            '</Relationships>')
    drels = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
             '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>'
             '</Relationships>')
    core = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><cp:coreProperties '
            'xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/">'
            f'<dc:title>{_x(title)}</dc:title><dc:creator>Prisma SASE POV Runner</dc:creator></cp:coreProperties>')
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in (("[Content_Types].xml", ct), ("_rels/.rels", rels), ("word/document.xml", doc),
                           ("word/_rels/document.xml.rels", drels), ("word/styles.xml", styles), ("docProps/core.xml", core)):
            z.writestr(name, data)
    return buf.getvalue()

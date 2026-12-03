"""Report exporters: JSON, CSV and a self-contained HTML report (no scripts or
external resources, every dynamic value HTML-escaped)."""

import csv
import datetime
import html
import json
import os
import re
import uuid

VERDICT_COLORS = {
    "CRITICAL": "#ef4444",
    "HIGH": "#f97316",
    "MEDIUM": "#eab308",
    "LOW": "#38bdf8",
    "TEST": "#a78bfa",
    "NO INDICATORS": "#22c55e",
}


def verdict_color(verdict):
    for prefix, color in VERDICT_COLORS.items():
        if str(verdict).upper().startswith(prefix):
            return color
    return "#94a3b8"


def export_json(payload, path):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2, default=str)


def csv_safe(value):
    """Spreadsheet formula injection guard: a cell that starts with = + - @ (or a tab / carriage return) is run as a
    formula by Excel and LibreOffice. File names and evidence strings come from untrusted files, so they are prefixed
    with an apostrophe, the standard mitigation, before they are written to a CSV."""
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


def export_csv(reports, path):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["file", "kind", "sha256", "score", "verdict", "top_findings"])
        for r in reports:
            risk = r["risk_assessment"]
            writer.writerow([
                csv_safe(r.get("file")), (r.get("file_info") or {}).get("kind"), (r.get("hashes") or {}).get("sha256"),
                risk["score"], risk["verdict"], csv_safe(" | ".join(risk.get("reasons", [])[:3])),
            ])


def ioc_rows(report):
    """Indicators of compromise for one scan: [(type, value, defanged, note)]. File hashes are always included;
    URLs and IPs are the ones left after Ryzage's noise filter."""
    from analyzers.ioc_filter import defang
    hashes = report.get("hashes") or {}
    rows = []
    for key, name in (("sha256", "sha256"), ("sha1", "sha1"), ("md5", "md5")):
        if hashes.get(key):
            rows.append((name, hashes[key], hashes[key], "hash of the scanned file"))
    fp = report.get("similarity") or {}
    if fp.get("imphash"):
        rows.append(("imphash", fp["imphash"], fp["imphash"], "import hash"))
    if fp.get("fuzzy"):
        rows.append(("fuzzy", fp["fuzzy"], fp["fuzzy"], "ssdeep-style fuzzy hash"))
    strings = report.get("string_analysis") or {}
    for url in strings.get("urls") or []:
        rows.append(("url", url, defang(url), "found in the file's text"))
    for ip in strings.get("ips") or []:
        rows.append(("ipv4", ip, defang(ip), "found in the file's text"))
    return rows


def export_iocs_csv(report, path):
    """Write the indicator list as CSV (values go through the spreadsheet formula guard); returns the row count."""
    rows = ioc_rows(report)
    sha = (report.get("hashes") or {}).get("sha256") or ""
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["type", "value", "defanged", "note", "source_file_sha256", "verdict"])
        for kind, value, defanged, note in rows:
            writer.writerow([kind, csv_safe(value), csv_safe(defanged), note, sha, report["risk_assessment"]["verdict"]])
    return len(rows)


STIX_NAMESPACE = uuid.UUID("5f0e2a5e-7d3a-4c1e-9b4e-53746174696b")


def _stix_id(kind, *parts):
    return "{}--{}".format(kind, uuid.uuid5(STIX_NAMESPACE, "|".join(str(p) for p in parts)))


def _stix_quote(value):
    return str(value).replace("\\", "\\\\").replace("'", "\\'")


def stix_bundle(report, now=None):
    """A STIX 2.1 bundle: Ryzage as the identity, one indicator per hash/URL/IP, and an attack-pattern per
    ATT&CK technique linked to the file indicator. Ids are derived from the content so re-exports match."""
    from ryzage_gui.core import viewmodel
    stamp = (now or datetime.datetime.now(datetime.timezone.utc)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    risk = report["risk_assessment"]
    verdict = str(risk["verdict"])
    flagged = verdict.upper().startswith(("MEDIUM", "HIGH", "CRITICAL"))
    kinds = ["anomalous-activity"] if flagged else ["benign"]
    ident = {"type": "identity", "spec_version": "2.1", "id": _stix_id("identity", "Ryzage"),
             "created": stamp, "modified": stamp, "name": "Ryzage", "identity_class": "system"}
    objects = [ident]
    patterns = []
    hashes = report.get("hashes") or {}
    names = (("sha256", "SHA-256"), ("sha1", "SHA-1"), ("md5", "MD5"))
    file_ind = None
    for key, label in names:
        if hashes.get(key):
            file_ind = file_ind or _stix_id("indicator", "file", hashes[key])
            patterns.append(("file", "[file:hashes.'{}' = '{}']".format(label, _stix_quote(hashes[key])), hashes[key]))
    strings = report.get("string_analysis") or {}
    for url in strings.get("urls") or []:
        patterns.append(("url", "[url:value = '{}']".format(_stix_quote(url)), url))
    for ip in strings.get("ips") or []:
        if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", ip):
            patterns.append(("ip", "[ipv4-addr:value = '{}']".format(_stix_quote(ip)), ip))
    desc = "Ryzage verdict {} (score {}/{}). Static analysis only: a heuristic, not proof.".format(
        verdict, risk["score"], risk["max_score"])
    first_id = None
    for kind, pattern, value in patterns:
        iid = _stix_id("indicator", kind, value)
        first_id = first_id or iid
        objects.append({"type": "indicator", "spec_version": "2.1", "id": iid, "created": stamp, "modified": stamp,
                        "created_by_ref": ident["id"], "name": "{}: {}".format(kind, value)[:120],
                        "description": desc, "indicator_types": kinds, "pattern": pattern, "pattern_type": "stix",
                        "valid_from": stamp, "confidence": min(max(int(risk["score"]), 5), 90)})
    if file_ind:
        first_id = file_ind if any(o["id"] == file_ind for o in objects) else first_id
    for tid, name, tactic, _src, _ev in viewmodel.attack_rows(report):
        apid = _stix_id("attack-pattern", tid)
        objects.append({"type": "attack-pattern", "spec_version": "2.1", "id": apid, "created": stamp,
                        "modified": stamp, "name": name,
                        "external_references": [{"source_name": "mitre-attack", "external_id": tid}]})
        if first_id:
            objects.append({"type": "relationship", "spec_version": "2.1", "id": _stix_id("relationship", first_id, apid),
                            "created": stamp, "modified": stamp, "relationship_type": "indicates",
                            "source_ref": first_id, "target_ref": apid})
    return {"type": "bundle", "id": _stix_id("bundle", hashes.get("sha256") or report.get("file"), stamp),
            "objects": objects}


def export_stix(report, path):
    bundle = stix_bundle(report)
    export_json(bundle, path)
    return sum(1 for o in bundle["objects"] if o["type"] == "indicator")


NAVIGATOR_VERSIONS = {"attack": "15", "navigator": "5.1.0", "layer": "4.5"}


def navigator_layer(counts, name, comments=None):
    """An ATT&CK Navigator layer. `counts` maps technique id -> number of files (score) and optional comment."""
    comments = comments or {}
    peak = max(counts.values()) if counts else 1
    return {
        "name": name,
        "versions": dict(NAVIGATOR_VERSIONS),
        "domain": "enterprise-attack",
        "description": "Capabilities found by Ryzage static analysis (not observed behaviour).",
        "sorting": 3,
        "layout": {"layout": "side", "showName": True, "showID": True},
        "hideDisabled": False,
        "techniques": [{"techniqueID": tid, "score": n, "comment": comments.get(tid, ""), "enabled": True}
                       for tid, n in sorted(counts.items())],
        "gradient": {"colors": ["#ffe4a8", "#ff6666"], "minValue": 0, "maxValue": max(peak, 1)},
        "legendItems": [], "metadata": [], "links": [], "showTacticRowBackground": False,
        "tacticRowBackground": "#dddddd", "selectTechniquesAcrossTactics": True,
        "selectSubtechniquesWithParent": False,
    }


def export_navigator_layer(report, path):
    """Write one report's techniques as a Navigator layer; returns how many techniques it holds."""
    from ryzage_gui.core import viewmodel
    rows = viewmodel.attack_rows(report)
    counts = {tid: 1 for tid, *_rest in rows}
    comments = {tid: "; ".join(x for x in (sources, evidence) if x) for tid, _n, _t, sources, evidence in rows}
    layer = navigator_layer(counts, "Ryzage: " + os.path.basename(str(report.get("file") or "file")), comments)
    export_json(layer, path)
    return len(counts)


def export_history_navigator(counts, path, label="Ryzage scan history"):
    export_json(navigator_layer(counts, label), path)
    return len(counts)


def _e(value):
    return html.escape(str(value if value is not None else ""), quote=True)


def _rows(items):
    return "".join("<tr>{}</tr>".format("".join("<td>{}</td>".format(_e(c)) for c in row)) for row in items)


def _extra_sections(report, similar):
    out = []
    fmt = report.get("format_analysis") or {}
    if fmt.get("applicable"):
        rows = _rows([(f["family"], f["points"], f["label"]) for f in fmt.get("findings", [])]) \
            or "<tr><td colspan='3'>Nothing suspicious found</td></tr>"
        out.append("<h2>File-format check ({})</h2><table><tr><th>Family</th><th>Points</th><th>Finding</th></tr>{}</table>"
                   .format(_e(fmt.get("type")), rows))
    fp = report.get("similarity") or {}
    fprows = [(k, v) for k, v in (("Imphash", fp.get("imphash")), ("Fuzzy hash", fp.get("fuzzy"))) if v]
    if fprows:
        out.append("<h2>Fingerprints</h2><table>{}</table>".format(_rows(fprows)))
    if similar:
        out.append("<h2>Similar files you scanned before</h2><table><tr><th>File</th><th>Verdict</th><th>Why</th></tr>{}</table>"
                   .format(_rows([(m["filename"], m["verdict"], "; ".join(m["why"])) for m in similar])))
    return "".join(out)


def render_html(report, similar=None):
    """The report as one self-contained HTML string (also what the PDF export prints)."""
    import tempfile
    fd, tmp = tempfile.mkstemp(suffix=".html")
    os.close(fd)
    try:
        export_html(report, tmp, similar=similar)
        with open(tmp, encoding="utf-8") as fh:
            return fh.read()
    finally:
        os.remove(tmp)


def export_html(report, path, similar=None):
    risk = report["risk_assessment"]
    color = verdict_color(risk["verdict"])
    hashes = report.get("hashes") or {}
    info = report.get("file_info") or {}
    meta = report.get("meta") or {}

    breakdown = _rows([(k, "{} / {}".format(v, risk["caps"].get(k, "?"))) for k, v in risk["breakdown"].items()])
    findings = "".join("<li>{}</li>".format(_e(r)) for r in risk.get("reasons", [])) or "<li>None</li>"
    notes = "".join("<li>{}</li>".format(_e(n)) for n in risk.get("notes", []))
    yara = _rows([(m.get("rule"), str(m.get("severity")).upper(), m.get("attack") or "", m.get("description"))
                  for m in (report.get("yara_analysis") or {}).get("matches", [])]) or "<tr><td colspan='4'>No matches</td></tr>"
    sections = _rows([(s["name"], s["entropy"], s["raw_size"], "flagged" if s.get("flagged") else "")
                      for s in (report.get("pe_analysis") or {}).get("sections", [])])
    from ryzage_gui.core import viewmodel
    attack_rows = _rows([(t, n, tac, src, ev) for t, n, tac, src, ev in viewmodel.attack_rows(report)]) \
        or "<tr><td colspan='5'>None identified</td></tr>"
    sig = report.get("signature") or {}
    signer = sig.get("signer") or {}
    sig_rows = _rows([("Status", sig.get("summary")), ("Signer", signer.get("subject")), ("Issuer", signer.get("issuer")),
                      ("Valid", "{} to {}".format(signer.get("not_before"), signer.get("not_after")))]) \
        if sig.get("applicable") and sig.get("present") else \
        _rows([("Status", sig.get("summary") or "Not a PE file")])
    iocs = report.get("iocs_defanged") or {}
    ioc_rows = _rows([("URL", u) for u in iocs.get("urls", [])] + [("IP", i) for i in iocs.get("ips", [])]) \
        or "<tr><td colspan='2'>None</td></tr>"

    document = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Ryzage report - {title}</title>
<style>
body{{font:15px/1.5 system-ui,Segoe UI,Roboto,sans-serif;margin:2rem auto;max-width:900px;padding:0 1rem;color:#1e293b}}
h1{{margin-bottom:.2rem}} h2{{margin-top:2rem;border-bottom:1px solid #e2e8f0;padding-bottom:.3rem}}
.badge{{display:inline-block;padding:.3rem .9rem;border-radius:999px;color:#fff;font-weight:700;background:{color}}}
table{{border-collapse:collapse;width:100%;margin:.5rem 0}} td,th{{border:1px solid #e2e8f0;padding:.35rem .6rem;text-align:left;word-break:break-all}}
code{{background:#f1f5f9;padding:.1rem .3rem;border-radius:4px}} .muted{{color:#64748b}}
</style></head><body>
<h1>Ryzage report</h1>
<p class="muted">{path}<br>Generated {when} by Ryzage {version}. Static analysis only; this is a heuristic, not a verdict.</p>
<p><span class="badge">{verdict}</span> &nbsp; <strong>Risk score {score} / {maxscore}</strong></p>
<h2>Findings</h2><ul>{findings}</ul>
{notes_block}
<h2>Score breakdown</h2><table><tr><th>Category</th><th>Points</th></tr>{breakdown}</table>
<h2>File</h2><table>
<tr><td>Type</td><td>{kind}</td></tr><tr><td>Size</td><td>{size} bytes</td></tr>
<tr><td>MD5</td><td><code>{md5}</code></td></tr><tr><td>SHA-1</td><td><code>{sha1}</code></td></tr>
<tr><td>SHA-256</td><td><code>{sha256}</code></td></tr></table>
<h2>Digital signature</h2><table>{sig_rows}</table>
<h2>MITRE ATT&amp;CK (capabilities, not observed behaviour)</h2><table><tr><th>ID</th><th>Technique</th><th>Tactic</th><th>Source</th><th>Evidence</th></tr>{attack_rows}</table>
<h2>YARA matches</h2><table><tr><th>Rule</th><th>Severity</th><th>ATT&amp;CK</th><th>Description</th></tr>{yara}</table>
<h2>PE sections</h2><table><tr><th>Name</th><th>Entropy</th><th>Raw size</th><th></th></tr>{sections}</table>
<h2>Network indicators (defanged)</h2><table>{iocs}</table>
{extra}
</body></html>""".format(
        title=_e(info.get("kind", "file")), color=color, path=_e(report.get("file")),
        when=_e(meta.get("analyzed_at_utc")), version=_e(meta.get("version")),
        verdict=_e(risk["verdict"]), score=_e(risk["score"]), maxscore=_e(risk["max_score"]),
        findings=findings, notes_block=("<h2>Notes</h2><ul>{}</ul>".format(notes) if notes else ""),
        breakdown=breakdown, kind=_e(info.get("description")), size=_e(info.get("size_bytes")),
        md5=_e(hashes.get("md5")), sha1=_e(hashes.get("sha1")), sha256=_e(hashes.get("sha256")),
        yara=yara, sig_rows=sig_rows, attack_rows=attack_rows, sections=sections or "<tr><td colspan='4'>Not a PE file</td></tr>", iocs=ioc_rows,
        extra=_extra_sections(report, similar))
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(document)

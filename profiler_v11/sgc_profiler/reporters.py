"""Pure deterministic renderers for the sgc-profile/v1 aggregate."""

import json

from .estimator import CATEGORIES

FORMATS = ("json", "sarif", "markdown", "text")
SARIF_SCHEMA = ("https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/"
                "os/schemas/sarif-schema-2.1.0.json")
_RULES = {
    "compressible": ("SGC001", "Large compressible assets"),
    "possibly_precompressed": ("SGC002", "Large high-entropy assets, possibly precompressed"),
}


def render_json(report):
    return json.dumps(report, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False) + "\n"


def _note(row):
    return (f"{_RULES[row['kind']][1]} ({row['extension']}). "
            f"{row['files']:,} file(s) totaling {row['size_bytes']:,} bytes.")


def render_sarif(report):
    rules = [{"id": code, "shortDescription": {"text": title},
              "defaultConfiguration": {"level": "note"}} for code, title in _RULES.values()]
    results = [{
        "ruleId": _RULES[row["kind"]][0],
        "level": "note",
        "message": {"text": _note(row) + " " + report["caveat"]},
        "properties": dict(row),
    } for row in report["hotspots"]]
    return render_json({
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {**report["tool"], "rules": rules}},
            "results": results,
            "properties": {"profile": report},
        }],
    })


def _table(headers, rows, markdown):
    if markdown:
        def line(row):
            return "| " + " | ".join(row) + " |"
        yield line(headers)
        yield line(["---"] + ["---:"] * (len(headers) - 1))
        for row in rows:
            yield line(row)
    else:
        widths = [max(map(len, column)) for column in zip(headers, *rows)]
        for row in [headers, *rows]:
            yield "  ".join(value.rjust(width) if i else value.ljust(width)
                            for i, (value, width) in enumerate(zip(row, widths))).rstrip()


def _human(report, markdown):
    summary = report["summary"]
    coverage = report["coverage"]
    limits = report["limits"]
    lo, hi = summary["estimated_savings_bytes"]
    title = f"Game asset profile | sgc_profiler {report['tool']['version']}"
    lines = [
        ("## " if markdown else "") + title, "",
        ("> " if markdown else "") + report["caveat"], "",
        f"Estimated savings for profiled files range from {lo:,} to {hi:,} bytes.",
        f"Profiled {summary['files']:,} files totaling {summary['size_bytes']:,} bytes.  ",
        f"Read {coverage['bytes_read']:,} of {limits['max_sample_bytes']:,} allowed bytes. "
        f"Used {summary['sampled_bytes']:,} bytes for estimates.  ",
        f"Considered {coverage['candidates_considered']:,} candidates in "
        f"{coverage['directories_scanned']:,} directories. "
        f"Encountered {coverage['io_errors']:,} I/O errors.", "",
    ]
    if coverage["limited_by"]:
        lines += ["Scan limited by " + ", ".join(coverage["limited_by"]) + ".", ""]
    if coverage["io_errors"]:
        lines += ["I/O errors left part of the tree unprofiled.", ""]
    lines += list(_table(["Category", "Files"],
                         [[k, f"{summary['categories'][k]:,}"] for k in CATEGORIES], markdown))
    if report["extensions"]:
        lines += ["", ("### " if markdown else "") + "Extensions", ""]
        headers = ["Type", "Files", "Bytes", "High", "Medium", "Low", "Skip", "Save min", "Save max"]
        rows = []
        for ext, row in report["extensions"].items():
            values = [row["files"], row["size_bytes"], *(row["categories"][k] for k in CATEGORIES),
                      *row["estimated_savings_bytes"]]
            rows.append([ext, *(f"{v:,}" for v in values)])
        lines += list(_table(headers, rows, markdown))
        lines += ["", "Savings columns use bytes. Skip means incompressible or too little evidence."]
    if coverage["refusals"]:
        lines += [""]
        rows = [[reason, f"{count:,}"] for reason, count in coverage["refusals"].items()]
        lines += list(_table(["Refused entries", "Count"], rows, markdown))
    if report["hotspots"]:
        lines += ["", ("### " if markdown else "") + "Large assets", ""]
        lines += ["- " + _note(row) for row in report["hotspots"]]
    if not markdown:
        lines = [line.rstrip() for line in lines]
    return "\n".join(lines) + "\n"


def render_markdown(report):
    return _human(report, True)


def render_text(report):
    return _human(report, False)


def render(report, fmt="text"):
    functions = {"json": render_json, "sarif": render_sarif,
                 "markdown": render_markdown, "text": render_text}
    if fmt not in functions:
        raise ValueError("unsupported report format")
    return functions[fmt](report)

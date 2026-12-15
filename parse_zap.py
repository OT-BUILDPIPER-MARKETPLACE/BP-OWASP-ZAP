#!/usr/bin/env python3

import csv
import html
import json
import os
import re
import sys
from collections import Counter
from datetime import datetime, timezone

SEVERITY = {
    "INFO": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}

RISK_CODES = {
    "-1": "INFO",
    "0": "INFO",
    "1": "LOW",
    "2": "MEDIUM",
    "3": "HIGH",
    "4": "CRITICAL",
}
MAX_EVIDENCE_LENGTH = 400


def clean(value):
    value = html.unescape(str(value or ""))
    value = re.sub(r"<[^>]*>", " ", value)
    return re.sub(r"\s+", " ", value).strip()


def short_evidence(value):
    value = clean(value)
    if len(value) > MAX_EVIDENCE_LENGTH:
        return value[:MAX_EVIDENCE_LENGTH].rstrip() + "… [truncated]"
    return value


def normalize_risk(alert):
    risk = str(
        alert.get("riskdesc") or alert.get("risk") or ""
    ).upper().strip()

    risk = risk.split("(", 1)[0].strip()

    if risk in SEVERITY:
        return risk

    code = str(alert.get("riskcode", "")).strip()
    return RISK_CODES.get(code, "INFO")


def load_report(path):
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Unable to read ZAP JSON: {exc}") from exc

    if not isinstance(data, dict):
        raise ValueError("ZAP JSON root must be an object")

    if not isinstance(data.get("site", []), list):
        raise ValueError("ZAP JSON site field must be a list")

    return data


def extract_findings(data, target_url):
    findings = []
    alert_groups = 0

    for site in data.get("site", []) or []:
        if not isinstance(site, dict):
            continue

        for alert in site.get("alerts", []) or []:
            if not isinstance(alert, dict):
                continue

            alert_groups += 1
            severity = normalize_risk(alert)
            instances = alert.get("instances") or [{}]

            for instance in instances:
                if not isinstance(instance, dict):
                    instance = {}

                url = (
                    instance.get("uri")
                    or alert.get("url")
                    or site.get("name")
                    or target_url
                )

                references = re.findall(
                    r"https?://[^\s<>\"']+", clean(alert.get("reference"))
                )
                if not references and clean(alert.get("reference")):
                    references = [clean(alert.get("reference"))]

                description = clean(alert.get("desc"))
                evidence = short_evidence(instance.get("evidence"))
                if instance.get("otherinfo") or alert.get("other"):
                    other_info = clean(instance.get("otherinfo") or alert.get("other"))
                else:
                    other_info = ""

                findings.append({
                    "severity": severity,
                    "plugin_id": str(alert.get("pluginid", "")),
                    "title": clean(
                        alert.get("alert")
                        or alert.get("name")
                        or "Unnamed ZAP alert"
                    ),
                    "url": str(url),
                    "description": description,
                    "method": clean(instance.get("method")),
                    "parameters": clean(instance.get("param")),
                    "attack": short_evidence(instance.get("attack")),
                    "evidence": evidence,
                    "other_info": short_evidence(other_info),
                    "solution": clean(alert.get("solution")),
                    "documentation": "\n".join(references),
                    "cwe_id": clean(alert.get("cweid")),
                    "wasc_id": clean(alert.get("wascid")),
                })

    # Remove exact repeats, then consolidate instances by vulnerability so
    # variable evidence (for example, per-response CSP nonces) cannot create
    # repeated CSV rows.
    unique = {}
    for item in findings:
        key = tuple(item.get(field, "") for field in (
            "severity", "plugin_id", "title", "url", "method", "parameters",
        ))
        unique.setdefault(key, item)
    consolidated = {}
    for item in unique.values():
        key = (item["severity"], item["plugin_id"], item["title"])
        if key not in consolidated:
            consolidated[key] = {
                **item,
                "urls": [], "methods": [], "parameters_list": [], "evidence_list": [],
                "attack_list": [], "other_info_list": [], "references": [],
            }
        finding = consolidated[key]
        for field, value in (("urls", item["url"]), ("methods", item["method"]),
                             ("parameters_list", item["parameters"])):
            if value and value not in finding[field]:
                finding[field].append(value)
        for field, value in (("evidence_list", item["evidence"]),
                             ("attack_list", item["attack"]),
                             ("other_info_list", item["other_info"])):
            # Keep one representative sample instead of repeating long,
            # per-response values such as CSP nonces for every endpoint.
            if value and not finding[field]:
                finding[field].append(value)
        for reference in item["documentation"].splitlines():
            if reference and reference not in finding["references"]:
                finding["references"].append(reference)
        if item["description"] and not finding["description"]:
            finding["description"] = item["description"]
    return list(consolidated.values()), alert_groups


def finding_status(severity, threshold):
    if SEVERITY[severity] >= SEVERITY[threshold]:
        return "Failed"

    if severity in ("MEDIUM", "LOW"):
        return "Warning"

    return "Info"


def write_csv(path, findings, threshold):
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)

    headers = [
        "S.No",
        "Tool",
        "Category",
        "Status",
        "Severity",
        "Affected URLs",
        "Methods",
        "Affected Parameters",
        "Check ID",
        "Title / Message",
        "Cause / Description",
        "Evidence",
        "Recommendation / Fix",
        "Documentation",
        "CWE",
        "WASC",
    ]

    rank = {
        "CRITICAL": 0,
        "HIGH": 1,
        "MEDIUM": 2,
        "LOW": 3,
        "INFO": 4,
    }
    findings.sort(key=lambda item: rank[item["severity"]])

    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.writer(f, quoting=csv.QUOTE_NONNUMERIC)
        writer.writerow(headers)

        for number, item in enumerate(findings, 1):
            writer.writerow([
                number,
                "OWASP ZAP",
                "DAST",
                finding_status(item["severity"], threshold),
                item["severity"],
                "\n".join(item.get("urls", [item["url"]])),
                "; ".join(item.get("methods", [])),
                "; ".join(item.get("parameters_list", [])),
                item["plugin_id"],
                item["title"],
                item["description"],
                "\n".join(item.get("evidence_list", [])),
                item["solution"],
                "\n".join(item.get("references", [])),
                item["cwe_id"],
                item["wasc_id"],
            ])


def write_html(path, findings, threshold, template_path, app_name):
    with open(template_path, encoding="utf-8") as f:
        template = f.read()

    # A ZAP alert can have many instances at different URLs. Show the alert
    # once in HTML and retain every affected endpoint under that finding.
    report_findings = findings

    counts = Counter(item["severity"] for item in report_findings)
    badges = "".join(
        f'<span class="count {severity.lower()}">{severity}: {counts[severity]}</span>'
        for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
    )

    def esc(value):
        return html.escape(str(value or ""), quote=True)

    rows = []
    for item in report_findings:
        endpoint_list = "<ul>" + "".join(
            f"<li><code>{esc(url)}</code></li>" for url in item["urls"]
        ) + "</ul>"
        def render_values(values):
            return "<ul>" + "".join(f"<li>{esc(value)}</li>" for value in values) + "</ul>" if values else "Not provided by ZAP"

        reference_links = "<br>".join(
            f'<a href="{esc(ref)}" rel="noreferrer">{esc(ref)}</a>' if ref.startswith("https://") or ref.startswith("http://") else esc(ref)
            for ref in item.get("references", [])
        ) or "Not provided by ZAP"
        rows.append("""<article class="finding">
<h2><span class="severity {severity}">{severity}</span> {title}</h2>
<dl><dt>Where is the issue?</dt><dd>{endpoint_list}</dd>
<dt>Request method</dt><dd>{methods}</dd>
<dt>Affected parameters</dt><dd>{parameters}</dd>
<dt>Why is it happening?</dt><dd>{description}</dd>
<dt>Evidence / attack</dt><dd>{evidence}</dd>
<dt>How to fix it?</dt><dd>{solution}</dd>
<dt>How to verify?</dt><dd>Re-scan this endpoint after applying the fix. Confirm this alert no longer appears, then check the endpoint response and affected functionality.</dd>
<dt>References</dt><dd>{references}</dd>
<dt>CWE / WASC</dt><dd>{cwe} / {wasc}</dd></dl></article>""".format(
            severity=esc(item["severity"]), title=esc(item["title"]),
            endpoint_list=endpoint_list, description=esc(item["description"] or "No additional evidence was provided by ZAP."),
            methods=render_values(item.get("methods", [])),
            parameters=render_values(item.get("parameters_list", [])),
            evidence=render_values(item.get("evidence_list", []) + item.get("attack_list", []) + item.get("other_info_list", [])),
            solution=esc(item["solution"] or "Review the linked reference and validate the endpoint manually."),
            references=reference_links,
            cwe=esc(item.get("cwe_id") or "Not provided"),
            wasc=esc(item.get("wasc_id") or "Not provided"),
        ))

    body = "\n".join(rows) if rows else '<p class="empty">No findings were reported.</p>'
    rendered = template.replace("{{GENERATED_AT}}", esc(datetime.now(timezone.utc).isoformat()))
    rendered = rendered.replace("{{APP_NAME}}", esc(app_name))
    rendered = rendered.replace("{{THRESHOLD}}", esc(threshold))
    rendered = rendered.replace("{{COUNTS}}", badges)
    rendered = rendered.replace("{{FINDINGS}}", body)
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(rendered)


def build_summary(findings, alert_groups, threshold, policy, csv_path, app_name):
    counts = {severity: 0 for severity in SEVERITY}

    for item in findings:
        counts[item["severity"]] += 1

    threshold_findings = sum(
        1 for item in findings
        if SEVERITY[item["severity"]] >= SEVERITY[threshold]
    )

    if threshold_findings and policy == "FAIL":
        result = "FAIL"
    elif threshold_findings:
        result = "WARN"
    else:
        result = "PASS"

    return {
        "scan": {
            "app_name": app_name,
            "alerts_count": alert_groups,
            "findings_count": len(findings),
            "severity_counts": counts,
            "threshold": threshold,
            "threshold_findings": threshold_findings,
            "validation_failure_action": policy,
            "finding_status": result,
        },
        "reports": {
            "csv": csv_path,
        },
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }


def main():
    if len(sys.argv) not in (4, 5):
        print(
            "Usage: parse_zap.py <zap.json> <output.csv> <summary.json> [output.html]",
            file=sys.stderr,
        )
        return 2

    report_path, csv_path, summary_path = sys.argv[1:4]
    html_path = sys.argv[4] if len(sys.argv) == 5 else None

    threshold = os.getenv("FAIL_ON", "HIGH").upper().strip()
    if threshold == "INFORMATIONAL":
        threshold = "INFO"

    policy = os.getenv(
        "VALIDATION_FAILURE_ACTION", "WARN"
    ).upper().strip()
    app_name = os.getenv("APP_NAME", "AppName").strip() or "AppName"

    if policy == "WARNING":
        policy = "WARN"

    if threshold not in SEVERITY:
        print(f"Invalid FAIL_ON value: {threshold}", file=sys.stderr)
        return 2

    if policy not in ("WARN", "FAIL"):
        print(
            "VALIDATION_FAILURE_ACTION must be WARN or FAIL",
            file=sys.stderr,
        )
        return 2

    try:
        data = load_report(report_path)
        findings, alert_groups = extract_findings(
            data, os.getenv("TARGET_URL", "")
        )

        write_csv(csv_path, findings, threshold)
        if html_path:
            template_path = os.path.join(os.path.dirname(__file__), "report_template.html")
            write_html(html_path, findings, threshold, template_path, app_name)

        summary = build_summary(
            findings, alert_groups, threshold, policy, csv_path, app_name
        )

        os.makedirs(
            os.path.dirname(os.path.abspath(summary_path)),
            exist_ok=True,
        )

        with open(summary_path, "w", encoding="utf-8") as f:
            json.dump(summary, f, indent=2)

    except (ValueError, OSError, TypeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    scan = summary["scan"]

    print("\n========== OWASP ZAP DAST SUMMARY ==========")
    print(f"Alert groups       : {scan['alerts_count']}")
    print(f"Finding instances  : {scan['findings_count']}")

    for severity, count in scan["severity_counts"].items():
        print(f"{severity:12}: {count}")

    print(f"Threshold          : {threshold}")
    print(f"Threshold findings : {scan['threshold_findings']}")
    print(f"Policy             : {policy}")
    print(f"Result             : {scan['finding_status']}")
    print(f"CSV                : {csv_path}")
    if html_path:
        print(f"HTML               : {html_path}")
    print(f"Summary            : {summary_path}")
    print("============================================")

    if scan["threshold_findings"] and policy == "FAIL":
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())

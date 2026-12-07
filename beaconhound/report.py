"""Text, JSON and SARIF output."""
import json


def to_text(results):
    lines = []
    for path, score, findings in results:
        lines.append(f"{path}  risk score {score}/100")
        if not findings:
            lines.append("  no attack patterns found")
        for f in findings:
            lines.append(f"  [{f.severity}] {f.rule_id} {f.title} (+{f.points}) MITRE {f.mitre}")
            lines.append(f"      {f.detail}")
    return "\n".join(lines)


def to_json(results):
    return json.dumps([
        {
            "file": path,
            "risk_score": score,
            "findings": [
                {"rule_id": f.rule_id, "title": f.title, "severity": f.severity,
                 "points": f.points, "mitre": f.mitre, "detail": f.detail}
                for f in findings
            ],
        }
        for path, score, findings in results
    ], indent=2)


def to_sarif(results):
    rules_seen = {}
    sarif_results = []
    for path, _score, findings in results:
        for f in findings:
            rules_seen[f.rule_id] = f
            sarif_results.append({
                "ruleId": f.rule_id,
                "level": "error" if f.severity == "high" else "warning",
                "message": {"text": f"{f.title}: {f.detail} (MITRE {f.mitre})"},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": path}}}],
            })
    return json.dumps({
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {
                "name": "BeaconHound",
                "informationUri": "https://github.com/mbambosiphiwamandla-prog/beaconhound",
                "rules": [
                    {"id": rid, "name": f.title,
                     "shortDescription": {"text": f"{f.title} (MITRE {f.mitre})"}}
                    for rid, f in rules_seen.items()
                ],
            }},
            "results": sarif_results,
        }],
    }, indent=2)

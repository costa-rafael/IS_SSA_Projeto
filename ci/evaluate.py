# Security gate: lê o relatório de uma ferramenta e decide se o pipeline continua.
# Uso: python3 ci/evaluate.py <ferramenta> <relatorio.json> <exit code da ferramenta>
# Termina com 0 (PASS), 10 (WARN) ou 20 (FAIL).
import csv
import json
import sys
from datetime import date
from fnmatch import fnmatch

tool = sys.argv[1]
report = sys.argv[2]
exit_code = int(sys.argv[3])

if exit_code not in (0, 1, 2):
    sys.exit(f"{tool} não correu bem (exit code {exit_code})")

with open(report) as f:
    data = json.load(f)

# cada finding: (decisão, id, local, descrição)
findings = []

if tool == "gitleaks":
    for leak in data:
        findings.append(("FAIL", leak["RuleID"], f"{leak['File']}:{leak['StartLine']}", leak["Description"]))

elif tool == "bandit":
    for item in data["results"]:
        if item["issue_confidence"] == "LOW":
            continue
        if item["issue_severity"] == "HIGH":
            decision = "FAIL"
        elif item["issue_severity"] == "MEDIUM":
            decision = "WARN"
        else:
            continue
        file = item["filename"].split("/linkding/")[-1]
        findings.append((decision, item["test_id"], f"{file}:{item['line_number']}", item["issue_text"]))

elif tool == "trivy":
    for result in data.get("Results", []):
        for vuln in result.get("Vulnerabilities", []):
            if vuln["Severity"] == "CRITICAL" and vuln.get("FixedVersion"):
                decision = "FAIL"
            elif vuln["Severity"] in ("CRITICAL", "HIGH"):
                decision = "WARN"
            else:
                continue
            package = f"{vuln['PkgName']}@{vuln['InstalledVersion']}"
            findings.append((decision, vuln["VulnerabilityID"], package, vuln.get("Title", "")))
        for problem in result.get("Misconfigurations", []):
            if problem["Status"] != "FAIL":
                continue
            if problem["Severity"] == "CRITICAL":
                decision = "FAIL"
            elif problem["Severity"] == "HIGH":
                decision = "WARN"
            else:
                continue
            line = problem.get("CauseMetadata", {}).get("StartLine", "")
            findings.append((decision, problem["ID"], f"{result['Target']}:{line}", problem["Title"]))
        for secret in result.get("Secrets", []):
            findings.append(("FAIL", secret["RuleID"], f"{result['Target']}:{secret['StartLine']}", secret["Title"]))

elif tool == "zap":
    fail_rules = []
    with open("ci/zap-rules.tsv") as f:
        for line in f:
            columns = line.split("\t")
            if columns[1] == "FAIL":
                fail_rules.append(columns[0])
    for site in data["site"]:
        for alert in site["alerts"]:
            if alert["riskcode"] == "0":
                continue
            if alert["pluginid"] in fail_rules:
                decision = "FAIL"
            else:
                decision = "WARN"
            findings.append((decision, alert["pluginid"], alert["alert"], alert["riskdesc"]))

# riscos aceites: ferramenta, id, local, data de validade, motivo
accepted = []
with open("ci/accepted-risks.tsv") as f:
    for row in csv.reader(f, delimiter="\t"):
        if row and not row[0].startswith("#"):
            accepted.append(row)


def accepted_reason(rule, location):
    for a_tool, a_rule, a_location, valid_until, reason in accepted:
        if a_tool == tool and fnmatch(rule, a_rule) and fnmatch(location.lower(), a_location.lower()):
            if date.fromisoformat(valid_until) >= date.today():
                return reason
    return None


count = {"FAIL": 0, "WARN": 0, "ACEITE": 0}
results = []
lines = []
for decision, rule, location, description in findings:
    reason = accepted_reason(rule, location)
    if reason:
        decision = "ACEITE"
    count[decision] += 1
    results.append({"decisao": decision, "id": rule, "local": location,
                    "descricao": description, "motivo": reason or ""})
    lines.append(f"{decision:7} {rule:22} {location}")

if count["FAIL"] > 0:
    gate = "FAIL"
elif count["WARN"] > 0:
    gate = "WARN"
else:
    gate = "PASS"

lines.append(f"{tool}: {gate} (FAIL={count['FAIL']} WARN={count['WARN']} ACEITE={count['ACEITE']})")
print("\n".join(lines))

with open(report + ".gate.txt", "w") as f:
    f.write("\n".join(lines) + "\n")
with open(report + ".gate.json", "w") as f:
    json.dump({"tool": tool, "gate": gate, "count": count, "findings": results}, f, ensure_ascii=False)

if gate == "FAIL":
    sys.exit(20)
if gate == "WARN":
    sys.exit(10)

# Junta os resultados de todas as ferramentas num só ficheiro: reports/relatorio.html
import json
import os
from html import escape

tools = [
    ("Gitleaks (segredos)", "reports/gitleaks.json"),
    ("Trivy fs (dependências)", "reports/trivy-fs.json"),
    ("Bandit (código)", "reports/bandit.json"),
    ("Trivy config (Dockerfile)", "reports/trivy-config.json"),
    ("Trivy image (imagem Docker)", "reports/trivy-image.json"),
    ("ZAP (aplicação a correr)", "reports/zap/zap.json"),
]

gates = []
for name, report in tools:
    if os.path.exists(report + ".gate.json"):
        with open(report + ".gate.json") as f:
            gates.append((name, report, json.load(f)))
    else:
        gates.append((name, report, None))

decisions = [g["gate"] for name, report, g in gates if g]
if "FAIL" in decisions:
    overall = "FAIL"
elif len(decisions) < len(tools):
    overall = "INCOMPLETO (o pipeline parou antes de correr todas as ferramentas)"
elif "WARN" in decisions:
    overall = "WARN"
else:
    overall = "PASS"

html = "<html><head><meta charset='utf-8'><title>Relatório de segurança</title></head><body>\n"
html += f"<h1>Relatório de segurança - build {os.environ.get('BUILD_NUMBER', '')}</h1>\n"
html += f"<h2>Resultado: {overall}</h2>\n"

if os.path.exists("reports/risk-acceptance.txt"):
    with open("reports/risk-acceptance.txt") as f:
        html += "<p>" + escape(f.read()).replace("\n", "<br>") + "</p>\n"

html += "<table border='1' cellpadding='4'>\n"
html += "<tr><th>Ferramenta</th><th>Resultado</th><th>FAIL</th><th>WARN</th><th>ACEITE</th></tr>\n"
for name, report, g in gates:
    if g:
        c = g["count"]
        html += f"<tr><td>{name}</td><td>{g['gate']}</td><td>{c['FAIL']}</td><td>{c['WARN']}</td><td>{c['ACEITE']}</td></tr>\n"
    else:
        html += f"<tr><td>{name}</td><td>não correu</td><td></td><td></td><td></td></tr>\n"
html += "</table>\n"

for name, report, g in gates:
    if not g:
        continue
    html += f"<h2>{name}: {g['gate']}</h2>\n"
    html += f"<p>Relatório original: <a href='{report[len('reports/'):]}'>{report}</a></p>\n"
    if not g["findings"]:
        html += "<p>Sem problemas.</p>\n"
        continue
    html += "<table border='1' cellpadding='4'>\n"
    html += "<tr><th>Decisão</th><th>ID</th><th>Local</th><th>Descrição</th><th>Motivo (se aceite)</th></tr>\n"
    for item in g["findings"]:
        html += "<tr>"
        for key in ("decisao", "id", "local", "descricao", "motivo"):
            html += f"<td>{escape(str(item[key]))}</td>"
        html += "</tr>\n"
    html += "</table>\n"

html += "</body></html>\n"
with open("reports/relatorio.html", "w") as f:
    f.write(html)
print(f"Relatório: reports/relatorio.html ({overall})")

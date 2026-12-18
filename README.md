# linkding DevSecOps Parte II

Pipeline Jenkins com Security Gates para o linkding v1.46.2.

Requisitos: Docker com Compose v2, Git, browser e conta GitHub.

## Passos

1. Fork e clone deste repositório:
   ```bash
   git clone <link do fork>
   ```
2. Executar o Jenkins e obter a password inicial:
   ```bash
   docker compose up -d --build
   ```
   ```bash
   docker compose exec jenkins cat /var/jenkins_home/secrets/initialAdminPassword
   ```
3. Abrir http://localhost:8080, desbloqueie o Jenkins, instalar os suggested plugins e criar o utilizador administrador.
4. Criar um job: New Item, tipo Pipeline. Em Definition escolher "Pipeline script from SCM", SCM Git,
   com o URL deste repositório, branch `*/main` e script path `Jenkinsfile`.
5. Carregar em Build Now.
6. Para parar:
```bash
docker compose down
```

 `-v` apaga o histórico do Jenkins e os dados do Docker interno.

## Pipeline

- Checkout: clona o linkding v1.46.2 e confirma que o commit é o esperado.
- Prepare: prepara as imagens das ferramentas.
- Unit Tests: corre os testes do linkding. Se algum falhar, o pipeline pára.
- Gitleaks: procura segredos (passwords, tokens) no código.
- Trivy fs: procura vulnerabilidades nas dependências (Python e JavaScript).
- Bandit: análise estática do código Python.
- Build: constrói a imagem Docker do linkding.
- Trivy image: procura vulnerabilidades na imagem.
- ZAP: arranca a aplicação e faz um scan baseline (DAST).
- Risk Acceptance: só aparece quando há avisos. Alguém tem de aprovar com uma justificação.
- Release: marca a imagem como aprovada (`linkding:v1.46.2-approved`).

O pipeline corre quando há um push e também uma vez por dia, para apanhar vulnerabilidades novas.
Os relatórios de cada ferramenta ficam guardados nos artefactos do build, na pasta `reports`.

## Security gates

O script `ci/evaluate.py` lê o relatório de cada ferramenta e decide:

- FAIL, o pipeline pára: qualquer segredo, Bandit HIGH, Trivy CRITICAL que já tenha correção,
  regras marcadas como FAIL em `ci/zap-rules.tsv`.
- WARN, é preciso aceitar o risco: Bandit MEDIUM, Trivy HIGH ou CRITICAL sem correção,
  restantes alertas do ZAP.
- PASS, o pipeline continua.

Os riscos que aceitámos estão em `ci/accepted-risks.tsv`, cada um com uma data de validade.
Depois dessa data voltam a contar.

Para ver um FAIL, basta comentar a linha do `django@6.0.7` nesse ficheiro e voltar a correr o pipeline.
Pára no Trivy fs.

## CR-02 (Webhooks)

O pipeline já ajuda a verificar algumas coisas do CR-02, segredos no código (Gitleaks), pedidos com `verify=False` ou sem timeout (Bandit) e dependências vulneráveis (Trivy).

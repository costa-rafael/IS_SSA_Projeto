# linkding DevSecOps Parte II

Grupo C, Segurança de Software e Aplicacional (Iscte, 2026/2027). Parte II do projeto, que complementa o relatório de Threat Modelling da Parte I.

Pipeline Jenkins com Security Gates para o linkding v1.46.2.

Requisitos: Docker com Compose v2, Git e browser. O build corre dentro de um Docker-in-Docker privilegiado, pelo que o Docker Desktop deve ter memória suficiente (recomendado 8 GB).

## Passos

1. Clonar este repositório:
   ```bash
   git clone https://github.com/costa-rafael/IS_SSA_Projeto.git
   cd IS_SSA_Projeto
   ```
2. Executar o Jenkins e obter a password inicial:
   ```bash
   docker compose up -d --build
   ```
   ```bash
   docker compose exec jenkins cat /var/jenkins_home/secrets/initialAdminPassword
   ```
3. Abrir http://localhost:8080, desbloquear o Jenkins, instalar os suggested plugins e criar o utilizador administrador.
4. Criar um job: New Item, tipo Pipeline. Em Definition escolher "Pipeline script from SCM", SCM Git,
   com o URL deste repositório, branch `*/main` e script path `Jenkinsfile`.
5. Carregar em Build Now. Se houver avisos, o pipeline pára no Risk Acceptance e é preciso escrever uma justificação para continuar.
6. Para parar:
   ```bash
   docker compose down
   ```
   Com `-v` apaga também o histórico do Jenkins e os dados do Docker interno.

## Pipeline

- Checkout: clona o linkding v1.46.2 e confirma que o commit é o esperado.
- Prepare: prepara as imagens das ferramentas.
- Unit Tests: corre os testes do linkding. Se algum falhar, o pipeline pára.
- Gitleaks: procura segredos (passwords, tokens) no código.
- Trivy fs: procura vulnerabilidades nas dependências (Python e JavaScript).
- Bandit: análise estática do código Python.
- Trivy config: procura problemas no Dockerfile do linkding.
- Build: constrói a imagem Docker do linkding.
- Trivy image: procura vulnerabilidades na imagem.
- ZAP: arranca a aplicação e faz um scan baseline (DAST).
- Risk Acceptance: só aparece quando há avisos. Alguém tem de aprovar com uma justificação.
- Release: marca a imagem como aprovada (`linkding:v1.46.2-approved`).

O pipeline corre quando há um push e também uma vez por dia, para apanhar vulnerabilidades novas.
Os relatórios de cada ferramenta ficam guardados nos artefactos do build, na pasta `reports`.
O `relatorio.html` junta os resultados de todas as ferramentas num só ficheiro.

Para ver os resultados, abrir o build no Jenkins, ir a Build Artifacts e abrir `reports/relatorio.html`.
Mostra o resultado geral (PASS, WARN, FAIL ou INCOMPLETO), uma tabela com o número de FAIL, WARN e ACEITE
de cada ferramenta e a lista dos problemas encontrados. Se alguém aceitou o risco, aparece também quem foi
e a justificação.

## Security gates

O script `ci/evaluate.py` lê o relatório de cada ferramenta e decide:

- FAIL, o pipeline pára: qualquer segredo, Bandit HIGH, Trivy CRITICAL que já tenha correção,
  Dockerfile CRITICAL, regras marcadas como FAIL em `ci/zap-rules.tsv`.
- WARN, é preciso aceitar o risco: Bandit MEDIUM, Trivy HIGH (com ou sem correção) ou CRITICAL sem correção,
  Dockerfile HIGH, restantes alertas do ZAP.
- PASS, o pipeline continua.

Notas:
- O Bandit ignora achados de confiança LOW, o que pode excluir pedidos HTTP sem timeout.
- O ZAP corre em modo baseline (passivo) e sem autenticação, por isso só vê as páginas públicas.

Os riscos que aceitámos estão em `ci/accepted-risks.tsv`, cada um com uma data de validade.
Um risco aceite deixa de contar como FAIL ou WARN e passa a ACEITE (também se o achado era FAIL).
Depois da data de validade volta a contar.

Para ver um FAIL, basta comentar a linha do `django@6.0.7` nesse ficheiro e voltar a correr o pipeline.
Pára no Trivy fs.

## CR-02 (Webhooks)

O pipeline já ajuda a verificar algumas coisas do CR-02: segredos no código (Gitleaks), pedidos com `verify=False` (Bandit) e dependências vulneráveis (Trivy).

Outras coisas precisam de testes próprios, as ferramentas não as verificam sozinhas:
- validação dos URLs para evitar SSRF (AS-I05, TB-I02, TB-E02)
- assinatura HMAC dos pedidos (TB-S01, TB-T02)
- cada utilizador só acede aos seus webhooks (TB-S02, TB-T01, TB-E01)
- envio assíncrono e rate limiting (TB-D01, TB-D03)
- registo dos envios (TB-R01, TB-R02)

## Ligação à Parte I

A tabela corresponde à secção 6.4 do relatório.

| Controlo | Ameaças | Limites |
|---|---|---|
| Unit Tests | AS-E02, AS-I01 | só cobrem o que os testes do linkding já testam, não cobrem a partilha nem os Webhooks |
| Gitleaks | AS-I02, AS-S02, TB-S01, TB-T02 | segredos no código (token da API e segredo dos webhooks), não em execução |
| Trivy fs e image | AS-E03 | vulnerabilidades conhecidas, não falhas de lógica |
| Bandit | AS-E03, TB-T03, TB-D02 | `verify=False`; pedidos sem timeout só se o Bandit os reportar com confiança suficiente |
| Trivy config | AS-E03, TB-E03 | só avalia o Dockerfile |
| ZAP baseline | AS-T01 | passivo e sem autenticação, não valida autorização nem SSRF |
| Sem cobertura automática | AS-S01, AS-I04, AS-I05, TB-I02, TB-E01, TB-D01, TB-D03, TB-R01, TB-R02 | precisam de testes específicos |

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

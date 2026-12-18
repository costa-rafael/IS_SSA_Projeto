def gate(tool, report, status) {
  def result = sh(returnStatus: true, script: "python3 ci/evaluate.py ${tool} ${report} ${status}")
  if (result == 10) {
    env.SECURITY_WARN = 'true'
    unstable("${tool}: há avisos, é preciso aceitar o risco")
  } else if (result != 0) {
    error("${tool}: security gate FAIL")
  }
}

pipeline {
  agent { node { label ''; customWorkspace '/workspace/linkding-devsecops' } }
  options { skipDefaultCheckout(true); disableConcurrentBuilds() }
  triggers {
    pollSCM('H/2 * * * *')
    cron('H 3 * * *')
  }
  environment {
    LINKDING_VERSION = 'v1.46.2'
    LINKDING_COMMIT = 'f279015767b734c8f9a17c402adaa68bcd9f8d90'
    TRIVY = 'aquasec/trivy:0.77.0'
    APP_IMAGE = "linkding:${BUILD_NUMBER}"
    APP_CONTAINER = "linkding-${BUILD_NUMBER}"
    NETWORK = "linkding-net-${BUILD_NUMBER}"
  }
  stages {
    stage('Checkout') {
      steps {
        checkout scm
        sh '''
          rm -rf linkding reports
          mkdir -p reports/zap
          git clone --depth 1 --branch $LINKDING_VERSION https://github.com/sissbruecker/linkding.git linkding
          test "$(git -C linkding rev-parse HEAD)" = "$LINKDING_COMMIT"
        '''
      }
    }
    stage('Prepare') {
      steps {
        sh 'docker build -t bandit:local -f ci/Dockerfile.bandit ci'
        sh 'docker pull -q $TRIVY'
        sh 'docker pull -q ghcr.io/astral-sh/uv:0.13.15-python3.13-trixie-slim'
        sh 'docker pull -q zricethezav/gitleaks:v8.30.1'
        sh 'docker pull -q zaproxy/zap-stable:2.17.1'
      }
    }
    stage('Unit Tests') {
      steps {
        sh '''
          docker run --rm -u 1000:1000 -v "$WORKSPACE:/src" -w /src/linkding \
            -e HOME=/tmp -e UV_CACHE_DIR=/src/.uv-cache -e UV_PROJECT_ENVIRONMENT=/src/.venv \
            ghcr.io/astral-sh/uv:0.13.15-python3.13-trixie-slim \
            sh -c 'mkdir -p data && uv sync --locked --no-install-package uwsgi && uv run --no-sync pytest -n auto -q'
        '''
      }
    }
    stage('Gitleaks') {
      steps {
        script {
          def status = sh(returnStatus: true, script: '''
            docker run --rm -u 1000:1000 -v "$WORKSPACE:/src" -w /src/linkding zricethezav/gitleaks:v8.30.1 \
              dir . --config /src/ci/gitleaks.toml --redact --exit-code 0 \
              --report-format json --report-path /src/reports/gitleaks.json
          ''')
          gate('gitleaks', 'reports/gitleaks.json', status)
        }
      }
    }
    stage('Trivy fs') {
      steps {
        script {
          def status = sh(returnStatus: true, script: '''
            docker run --rm -u 1000:1000 -v "$WORKSPACE:/src" -w /src/linkding $TRIVY \
              fs --cache-dir /src/.trivy-cache --scanners vuln --skip-dirs docs --exit-code 0 \
              --format json --output /src/reports/trivy-fs.json .
          ''')
          gate('trivy', 'reports/trivy-fs.json', status)
        }
      }
    }
    stage('Bandit') {
      steps {
        script {
          def status = sh(returnStatus: true, script: '''
            docker run --rm -u 1000:1000 -v "$WORKSPACE:/src" -w /src/linkding bandit:local \
              -r bookmarks -x bookmarks/tests,bookmarks/tests_e2e,bookmarks/migrations \
              --exit-zero -f json -o /src/reports/bandit.json
          ''')
          gate('bandit', 'reports/bandit.json', status)
        }
      }
    }
    stage('Trivy config') {
      steps {
        script {
          def status = sh(returnStatus: true, script: '''
            docker run --rm -u 1000:1000 -v "$WORKSPACE:/src" -w /src/linkding $TRIVY \
              config --cache-dir /src/.trivy-cache --exit-code 0 \
              --format json --output /src/reports/trivy-config.json docker/default.Dockerfile
          ''')
          gate('trivy', 'reports/trivy-config.json', status)
        }
      }
    }
    stage('Build') {
      steps {
        sh 'docker build -t $APP_IMAGE -f linkding/docker/default.Dockerfile --target linkding linkding'
      }
    }
    stage('Trivy image') {
      steps {
        sh 'docker save $APP_IMAGE -o app-image.tar'
        script {
          def status = sh(returnStatus: true, script: '''
            docker run --rm -u 1000:1000 -v "$WORKSPACE:/src" -w /src $TRIVY \
              image --cache-dir /src/.trivy-cache --input app-image.tar --scanners vuln,secret --exit-code 0 \
              --format json --output reports/trivy-image.json
          ''')
          gate('trivy', 'reports/trivy-image.json', status)
        }
      }
    }
    stage('ZAP') {
      steps {
        sh '''
          docker network create $NETWORK
          docker run -d --name $APP_CONTAINER --network $NETWORK $APP_IMAGE
          for i in $(seq 1 30); do
            docker exec $APP_CONTAINER curl -fs http://127.0.0.1:9090/health && break
            sleep 2
          done
          chmod 777 reports/zap
        '''
        script {
          def status = sh(returnStatus: true, script: '''
            docker run --rm --network $NETWORK \
              -v "$WORKSPACE/reports/zap:/zap/wrk:rw" \
              -v "$WORKSPACE/ci/zap-rules.tsv:/zap/rules.tsv:ro" \
              zaproxy/zap-stable:2.17.1 zap-baseline.py \
              -t http://$APP_CONTAINER:9090 -m 1 -c /zap/rules.tsv -r zap.html -J zap.json
          ''')
          gate('zap', 'reports/zap/zap.json', status)
        }
      }
    }
    stage('Risk Acceptance') {
      when { expression { env.SECURITY_WARN == 'true' } }
      steps {
        script {
          try {
            timeout(time: 30, unit: 'MINUTES') {
              def answer = input(
                message: 'Há avisos de segurança. Depois de ver os relatórios, aceitas o risco?',
                ok: 'Aceitar risco',
                submitterParameter: 'APPROVER',
                parameters: [string(name: 'JUSTIFICACAO', description: 'Justificação')])
              if (!answer.JUSTIFICACAO?.trim()) {
                error('Falta a justificação')
              }
              writeFile file: 'reports/risk-acceptance.txt',
                        text: "Aprovado por: ${answer.APPROVER}\nJustificação: ${answer.JUSTIFICACAO}\n"
              env.RISK_ACCEPTED = 'true'
            }
          } catch (err) {
            unstable('Risco não aceite, não há release')
          }
        }
      }
    }
    stage('Release') {
      when { expression { env.SECURITY_WARN != 'true' || env.RISK_ACCEPTED == 'true' } }
      steps {
        sh 'docker tag $APP_IMAGE linkding:$LINKDING_VERSION-approved'
      }
    }
  }
  post {
    always {
      sh 'python3 ci/report.py || true'
      archiveArtifacts artifacts: 'reports/**', allowEmptyArchive: true
      sh 'rm -f app-image.tar'
      sh 'docker rm -f $APP_CONTAINER || true'
      sh 'docker network rm $NETWORK || true'
      sh 'docker image rm $APP_IMAGE || true'
    }
  }
}

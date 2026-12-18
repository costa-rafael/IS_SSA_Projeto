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
  environment {
    LINKDING_VERSION = 'v1.46.2'
    LINKDING_COMMIT = 'f279015767b734c8f9a17c402adaa68bcd9f8d90'
    TRIVY = 'aquasec/trivy:0.77.0'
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
        sh 'docker build -t bandit:local -f ci/Dockerfile.bandit ci'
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
  }
  post {
    always {
      archiveArtifacts artifacts: 'reports/**', allowEmptyArchive: true
    }
  }
}

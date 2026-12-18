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
        sh '''
          docker run --rm -u 1000:1000 -v "$WORKSPACE:/src" -w /src/linkding zricethezav/gitleaks:v8.30.1 \
            dir . --config /src/ci/gitleaks.toml --redact --exit-code 0 \
            --report-format json --report-path /src/reports/gitleaks.json
        '''
      }
    }
    stage('Trivy fs') {
      steps {
        sh '''
          docker run --rm -u 1000:1000 -v "$WORKSPACE:/src" -w /src/linkding $TRIVY \
            fs --cache-dir /src/.trivy-cache --scanners vuln --skip-dirs docs --exit-code 0 \
            --format json --output /src/reports/trivy-fs.json .
        '''
      }
    }
    stage('Bandit') {
      steps {
        sh 'docker build -t bandit:local -f ci/Dockerfile.bandit ci'
        sh '''
          docker run --rm -u 1000:1000 -v "$WORKSPACE:/src" -w /src/linkding bandit:local \
            -r bookmarks -x bookmarks/tests,bookmarks/tests_e2e,bookmarks/migrations \
            --exit-zero -f json -o /src/reports/bandit.json
        '''
      }
    }
  }
  post {
    always {
      archiveArtifacts artifacts: 'reports/**', allowEmptyArchive: true
    }
  }
}

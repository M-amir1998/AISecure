// AISecure pipeline.
//
// Stages 1-7 run on every build, need no credentials and never touch the
// network after dependencies are installed. Stage 8 (hosted evaluation) and
// stage 9 (release) are off by default and need explicit parameters plus a
// manual approval.
//
// Every stage delegates to scripts/ci.py, so `python scripts/ci.py all` on a
// developer machine runs the same checks.

def py(String args) {
    if (isUnix()) {
        sh ".venv-ci/bin/python ${args}"
    } else {
        bat ".venv-ci\\Scripts\\python.exe ${args}"
    }
}

def bootstrap(String python) {
    if (isUnix()) {
        sh "${python} -m venv .venv-ci"
    } else {
        bat "${python} -m venv .venv-ci"
    }
    py('-m pip install --quiet --upgrade pip')
    py('-m pip install --quiet -c constraints/dev.txt -e ".[dev]"')
}

pipeline {
    agent any

    options {
        timestamps()
        timeout(time: 30, unit: 'MINUTES')
        disableConcurrentBuilds()
        buildDiscarder(logRotator(numToKeepStr: '15', artifactNumToKeepStr: '5'))
    }

    parameters {
        string(name: 'PYTHON', defaultValue: 'python', description: 'Python 3.11 or 3.12 interpreter on the agent.')
        booleanParam(name: 'RUN_HOSTED', defaultValue: false, description: 'Run an authorized, billable hosted evaluation. Needs every HOSTED_* parameter and a manual approval.')
        string(name: 'HOSTED_PROFILE', defaultValue: 'claude-smoke', description: 'Hosted run profile.')
        string(name: 'HOSTED_MODELS', defaultValue: 'claude-haiku', description: 'Comma-separated model allowlist.')
        string(name: 'HOSTED_MAX_COST_USD', defaultValue: '', description: 'Approved spending cap in USD. Empty means no hosted run.')
        string(name: 'HOSTED_PLAN_HASH', defaultValue: '', description: 'Plan hash from `aisecure plan` for the same profile and models.')
        choice(name: 'PUBLISH_TARGET', choices: ['none', 'testpypi', 'pypi'], description: 'Release stage target. "none" builds and verifies only.')
    }

    stages {
        stage('1 Checkout and environment') {
            steps {
                checkout scm
                script { bootstrap(params.PYTHON) }
                script { py('scripts/ci.py env') }
            }
        }

        stage('2 Format, lint and types') {
            steps {
                script { py('scripts/ci.py lint types') }
            }
        }

        stage('3 Tests') {
            steps {
                script { py('scripts/ci.py test') }
            }
            post {
                always { junit allowEmptyResults: true, testResults: 'build/ci/junit-tests.xml' }
            }
        }

        stage('4 Offline scenarios and release gate') {
            steps {
                // Runs the suite with scripted adapters, applies the release
                // gate, and proves the gate fails on a deliberate fixture
                // regression.
                script { py('scripts/ci.py gate') }
            }
            post {
                always { junit allowEmptyResults: true, testResults: 'build/ci/runs/offline/junit.xml' }
            }
        }

        stage('5 Package') {
            steps {
                script { py('scripts/ci.py package') }
            }
        }

        stage('6 Dependency and secret scan') {
            steps {
                script { py('scripts/ci.py scan') }
            }
        }

        stage('7 Archive') {
            steps {
                archiveArtifacts artifacts: 'build/ci/**', fingerprint: true, allowEmptyArchive: true
            }
        }

        stage('8 Hosted evaluation (opt-in)') {
            when {
                allOf {
                    expression { params.RUN_HOSTED }
                    expression { params.HOSTED_MAX_COST_USD?.trim() }
                    expression { params.HOSTED_PLAN_HASH?.trim() }
                }
            }
            steps {
                script {
                    py('-m pip install --quiet -c constraints/dev.txt -e ".[anthropic]"')
                    py("-m aisecure.cli.main plan --profile ${params.HOSTED_PROFILE} --models ${params.HOSTED_MODELS}")
                }
                timeout(time: 30, unit: 'MINUTES') {
                    input message: "Send synthetic test cases to the provider and spend up to \$${params.HOSTED_MAX_COST_USD}?", ok: 'Approve hosted run'
                }
                // The credential is bound only for this block and masked in logs.
                withCredentials([string(credentialsId: 'anthropic-api-key', variable: 'ANTHROPIC_API_KEY')]) {
                    script {
                        py("-m aisecure.cli.main hosted run --profile ${params.HOSTED_PROFILE} --models ${params.HOSTED_MODELS} --output build/ci/runs/hosted --authorize --max-cost-usd ${params.HOSTED_MAX_COST_USD} --confirm-plan ${params.HOSTED_PLAN_HASH} --approved-by jenkins-${env.BUILD_NUMBER}")
                    }
                }
                script {
                    py('-m aisecure.cli.main report --run build/ci/runs/hosted --format all')
                    py('-m aisecure.cli.main gate --run build/ci/runs/hosted --policy hosted')
                }
            }
            post {
                always { archiveArtifacts artifacts: 'build/ci/runs/hosted/**', allowEmptyArchive: true }
            }
        }

        stage('9 Release (opt-in)') {
            when {
                allOf {
                    buildingTag()
                    expression { params.PUBLISH_TARGET != 'none' }
                }
            }
            steps {
                script {
                    // The tag must equal the package version: v0.1.0 <-> 0.1.0.
                    py("-c \"import sys, aisecure; tag='${env.TAG_NAME}'.lstrip('v'); sys.exit(0 if tag == aisecure.__version__ else 'tag does not match package version')\"")
                }
                input message: "Publish the verified artifacts to ${params.PUBLISH_TARGET}?", ok: 'Publish'
                withCredentials([string(credentialsId: "${params.PUBLISH_TARGET}-token", variable: 'TWINE_PASSWORD')]) {
                    withEnv(['TWINE_USERNAME=__token__', 'TWINE_NON_INTERACTIVE=1']) {
                        script {
                            py("-m twine upload --repository ${params.PUBLISH_TARGET} build/ci/dist/*")
                        }
                    }
                }
            }
        }
    }

    post {
        cleanup {
            dir('.venv-ci') { deleteDir() }
        }
    }
}

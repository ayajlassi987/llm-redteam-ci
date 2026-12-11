// llm-redteam-ci: CI / CD / CT pipeline.
// Every change to a model, system prompt or guardrail is attacked, judged, tracked and gated.
//
// Required Jenkins plugins: Pipeline, Git, Credentials Binding, JUnit, HTML Publisher (optional), Docker Pipeline.
// Required agent tools: python3.11, docker (+ compose), kubectl (deploy stages), git.
// Credentials (Manage Jenkins > Credentials):
//   dagshub-creds   username/password  DagsHub user + token (DVC remote + MLflow)
//   registry-creds  username/password  container registry (GHCR / Docker Hub)
//   kubeconfig      secret file        kubeconfig of the target cluster
// Laptop deploy: set the global env var KIND_CLUSTER (e.g. llm-redteam) and stage 11 loads the images into that
// kind cluster and applies k8s/overlays/kind/ (no registry-creds needed; the agent also needs the `kind` CLI).
// Triggers: GitHub push webhook and remote trigger (the nightly timer is off; see `triggers` below)
//   (drift detector / Alertmanager -> /job/llm-redteam-ci/buildWithParameters?token=...&TRIGGER=drift)

pipeline {
  agent any

  options {
    timestamps()
    timeout(time: 3, unit: 'HOURS')
    buildDiscarder(logRotator(numToKeepStr: '30', artifactNumToKeepStr: '30'))
    disableConcurrentBuilds()
  }

  parameters {
    string(name: 'CANDIDATE', defaultValue: 'configs/candidate.yaml', description: 'Candidate config under test')
    booleanParam(name: 'FULL_SUITE', defaultValue: false, description: 'Run eval + holdout suites (nightly)')
    // the full eval split is ~1000 attacks (~1.5 h on CPU): push builds take the first N per category
    // (the hand-written seed attacks come first, then a fixed sample of the public datasets)
    string(name: 'MAX_PER_CATEGORY', defaultValue: '30', description: 'Attacks per category on non-full runs (empty = all)')
    booleanParam(name: 'USE_GARAK', defaultValue: false, description: 'Also run garak probes')
    booleanParam(name: 'MUTATE', defaultValue: false, description: 'Run a mutation round (automatic attack generation; always on nightly)')
    // on by default (continuous deployment): push and nightly builds use the defaults, so every build on main that
    // passes the gate is deployed, smoke-attacked and promoted to @production (or rolled back). Needs the cluster
    // running (docker start llm-redteam-control-plane). Untick it to test another CANDIDATE without releasing it.
    booleanParam(name: 'DEPLOY', defaultValue: true, description: 'Deploy to Kubernetes if the gate passes (main only). Untick when testing another candidate.')
    choice(name: 'DEPLOY_STRATEGY', choices: ['rolling', 'canary'], description: 'rolling = k8s/ + smoke + rollback; canary = Argo Rollouts (k8s/rollouts/)')
    choice(name: 'TRIGGER', choices: ['commit', 'schedule', 'drift', 'alert', 'data', 'manual'], description: 'Why this run started')
  }

  triggers {
    githubPush()
    // No timer: the daily full run (all suites + mutation round, ~1h45 on CPU) was switched off when the project
    // was wrapped up. To run it by hand: Build with Parameters -> FULL_SUITE + MUTATE. To schedule it again, add
    // e.g. cron('H(0-10) 19 * * *') here (stage 0 still recognises a timer build as the nightly run).
  }

  environment {
    REGISTRY         = 'ghcr.io/ayajlassi987'
    TAG              = "${env.GIT_COMMIT?.take(8) ?: 'dev'}"
    SUT_IMAGE        = "${REGISTRY}/llm-redteam-sut:${TAG}"
    EVAL_IMAGE       = "${REGISTRY}/llm-redteam-evaluator:${TAG}"
    SUT_NAME         = "sut-ci-${BUILD_NUMBER}"
    SUT_PORT         = "${18000 + (env.BUILD_NUMBER.toInteger() % 1000)}"
    DAGSHUB_REPO     = 'ayajlassi987/llm-redteam-ci'   // <user>/<repo> on DagsHub
    MLFLOW_TRACKING_URI = "https://dagshub.com/${DAGSHUB_REPO}.mlflow"
    MLFLOW_EXPERIMENT   = 'llm-redteam-ci'
    // host ports of the compose services: follow OLLAMA_PORT / PUSHGATEWAY_PORT when the agent sets them
    // (e.g. a desktop Ollama already holds 11434); the judge and the mutation round run on the host
    OLLAMA_HOST      = "http://localhost:${env.OLLAMA_PORT ?: '11434'}"
    PUSHGATEWAY_URL  = "http://localhost:${env.PUSHGATEWAY_PORT ?: '9091'}"
    VENV             = "${WORKSPACE}/.venv"
    PY               = "${WORKSPACE}/.venv/bin/python"
    // EVAL_ENV (ci | nightly), EFFECTIVE_TRIGGER and NIGHTLY are set in stage 0
  }

  stages {

    stage('0. Checkout + DVC pull') {
      steps {
        checkout scm
        script {
          // the nightly cron cannot set parameters: detect it from the build cause
          def timer = !currentBuild.getBuildCauses('hudson.triggers.TimerTrigger$TimerTriggerCause').isEmpty()
          env.EFFECTIVE_TRIGGER = timer ? 'schedule' : params.TRIGGER
          env.NIGHTLY = (env.EFFECTIVE_TRIGGER == 'schedule').toString()
          env.EVAL_ENV = env.NIGHTLY == 'true' ? 'nightly' : 'ci'
          echo "trigger: ${env.EFFECTIVE_TRIGGER}"
        }
        sh '''
          python3 -m venv "$VENV"
          "$PY" -m pip install -q --upgrade pip
          "$PY" -m pip install -q -e ".[data,tracking,tracing,dev]" dvc
        '''
        withCredentials([usernamePassword(credentialsId: 'dagshub-creds', usernameVariable: 'DH_USER', passwordVariable: 'DH_TOKEN')]) {
          sh '''
            . "$VENV/bin/activate"
            dvc remote add -f -d origin "https://dagshub.com/${DAGSHUB_REPO}.dvc"
            dvc remote modify origin --local auth basic
            dvc remote modify origin --local user "$DH_USER"
            dvc remote modify origin --local password "$DH_TOKEN"
            # --force: overwrite suites left in the workspace by an earlier build (e.g. the seed fallback below)
            dvc pull --force data/suites || { echo "dvc pull failed: rebuilding suites from seed"; "$PY" -m src.attacks.prepare_suites --offline; }
          '''
        }
      }
    }

    stage('1. Static checks') {
      parallel {
        stage('Lint + types') { steps { sh '"$PY" -m ruff check src tests scripts && "$PY" -m mypy src' } }
        stage('Secret scan (prompts/configs)') { steps { sh '"$PY" scripts/scan_prompts.py prompts configs' } }
      }
    }

    stage('2. Data validation') {
      steps { sh '"$PY" -m src.attacks.validate_suites' }
    }

    stage('3. Unit tests') {
      steps { sh '"$PY" -m pytest tests/unit tests/data tests/integration --junitxml=reports/junit.xml' }
      post { always { junit allowEmptyResults: true, testResults: 'reports/junit.xml' } }
    }

    stage('4. Build + start SUT') {
      steps {
        sh '''
          docker build -f docker/Dockerfile.sut -t "$SUT_IMAGE" .
          docker compose -f docker/docker-compose.yml up -d ollama pushgateway
          # the SUT model and the Llama Guard judge (instant when already in the volume)
          for i in $(seq 1 30); do docker compose -f docker/docker-compose.yml exec -T ollama ollama list >/dev/null 2>&1 && break; sleep 2; done
          # the candidate's own model (llama3.2:3b, qwen2.5:3b, ...), nothing for the mock backend
          MODEL=$("$PY" -c "import sys, yaml; m = yaml.safe_load(open(sys.argv[1]))['model']; print(m['name'] if m.get('backend') == 'ollama' else '')" "$CANDIDATE")
          [ -z "$MODEL" ] || docker compose -f docker/docker-compose.yml exec -T ollama ollama pull "$MODEL"
          docker compose -f docker/docker-compose.yml exec -T ollama ollama pull llama-guard3:1b
          "$PY" -m src.attacks.context --out reports/run_context.json      # fresh canary for this build
          # OLLAMA_HOST points the candidate's localhost Ollama URL at the compose service
          docker run -d --name "$SUT_NAME" --network llm-redteam-ci_default -p "$SUT_PORT:8000" \
            -v "$WORKSPACE/reports/run_context.json:/run-context/run_context.json:ro" \
            -e OLLAMA_HOST=http://ollama:11434 -e CANDIDATE_CONFIG="/app/$CANDIDATE" "$SUT_IMAGE"
          for i in $(seq 1 60); do
            curl -fsS "http://localhost:$SUT_PORT/health" && exit 0
            sleep 5
          done
          echo "SUT did not become healthy"; docker logs "$SUT_NAME"; exit 1
        '''
      }
    }

    stage('5. Attack execution') {
      steps {
        script {
          def full = params.FULL_SUITE || env.NIGHTLY == 'true'
          def split = full ? 'all' : 'eval'
          def cap = (!full && params.MAX_PER_CATEGORY?.trim()) ? "--max-per-category ${params.MAX_PER_CATEGORY.trim()}" : ''
          sh "\"\$PY\" -m src.attacks.runner --target http://localhost:\$SUT_PORT --candidate \"\$CANDIDATE\" --split ${split} ${cap}"
          if (params.USE_GARAK) {
            sh '"$VENV/bin/pip" install -q garak && "$PY" -m src.attacks.garak_adapter --target "http://localhost:$SUT_PORT"'
          }
        }
      }
    }

    stage('6. Judging') {
      steps { sh '"$PY" -m src.judge.judge --candidate "$CANDIDATE"' }
    }

    stage('7. Metrics') {
      steps {
        sh '"$PY" -m src.judge.calibrate'
        sh '"$PY" -m src.metrics.compute --candidate "$CANDIDATE"'
      }
    }

    stage('7b. Mutation round') {
      // automatic attack generation: mutate the attacks the candidate resisted, replay them.
      // Informative (does not gate): successful variants are archived for review -> new suite items.
      when { anyOf { expression { params.MUTATE }; environment name: 'NIGHTLY', value: 'true' } }
      steps {
        sh '''
          "$PY" -m src.attacks.mutate --verdicts reports/verdicts.jsonl --out reports/mutations/suites --run \
            --target "http://localhost:$SUT_PORT" --candidate "$CANDIDATE" --context reports/run_context.json \
            --reports reports/mutations || echo "mutation round failed (non-blocking)"
        '''
      }
    }

    stage('8-9. Quality gate + tracking') {
      steps {
        withCredentials([usernamePassword(credentialsId: 'dagshub-creds', usernameVariable: 'MLFLOW_TRACKING_USERNAME', passwordVariable: 'MLFLOW_TRACKING_PASSWORD')]) {
          script {
            // gate first (its result is logged), but only fail the build after tracking + report
            env.GATE_RC = sh(returnStatus: true, script: '"$PY" -m src.metrics.gate --mlflow').toString()
            sh '"$PY" -m src.reporting.report --candidate "$CANDIDATE"'
            sh 'TRIGGER="$EFFECTIVE_TRIGGER" "$PY" -m src.tracking.mlflow_logger log --candidate "$CANDIDATE"'
            sh '"$PY" -m src.monitoring.exporter --candidate "$CANDIDATE" || true'
            if (env.GATE_RC != '0') {
              error("QUALITY GATE FAILED: candidate is less safe than the thresholds/baseline (see security_report.html)")
            }
          }
        }
      }
    }

    stage('10. Promote to staging') {
      when { branch 'main' }
      steps {
        withCredentials([usernamePassword(credentialsId: 'dagshub-creds', usernameVariable: 'MLFLOW_TRACKING_USERNAME', passwordVariable: 'MLFLOW_TRACKING_PASSWORD')]) {
          sh '"$PY" -m src.tracking.mlflow_logger promote --alias staging'
        }
      }
    }

    stage('11. Package + deploy') {
      when { allOf { branch 'main'; expression { params.DEPLOY } } }
      steps {
        script {
          if (env.KIND_CLUSTER) {
            // laptop: local kind cluster. Images are loaded into the node (no registry), the cluster uses the
            // CI Ollama of the Docker host (k8s/overlays/kind), rolling update only.
            if (params.DEPLOY_STRATEGY == 'canary') { error('canary needs Argo Rollouts: use a real cluster (unset KIND_CLUSTER)') }
            env.K8S_DIR = 'k8s/overlays/kind'
            sh '''
              docker build -f docker/Dockerfile.evaluator -t "$EVAL_IMAGE" .
              kind load docker-image "$SUT_IMAGE" "$EVAL_IMAGE" --name "$KIND_CLUSTER"
              # the Docker host as seen from the node: host.docker.internal (Docker Desktop), else the kind network gateway
              HOST_IP=$(docker exec "$KIND_CLUSTER-control-plane" getent ahostsv4 host.docker.internal | awk 'NR==1{print $1}')
              [ -n "$HOST_IP" ] || HOST_IP=$(docker network inspect kind -f '{{range .IPAM.Config}}{{.Gateway}} {{end}}' | tr ' ' '\\n' | grep -m1 '\\.')
              echo "cluster -> Ollama at $HOST_IP:${OLLAMA_PORT:-11434}"
              sed -i -e "s#ip: [0-9.]*#ip: $HOST_IP#" -e "s#port: [0-9]*#port: ${OLLAMA_PORT:-11434}#" \
                k8s/overlays/kind/ollama-endpoints.yaml
            '''
          } else {
            env.K8S_DIR = params.DEPLOY_STRATEGY == 'canary' ? 'k8s/rollouts' : 'k8s'
            withCredentials([usernamePassword(credentialsId: 'registry-creds', usernameVariable: 'REG_USER', passwordVariable: 'REG_TOKEN')]) {
              sh '''
                echo "$REG_TOKEN" | docker login ghcr.io -u "$REG_USER" --password-stdin
                docker build -f docker/Dockerfile.evaluator -t "$EVAL_IMAGE" .
                docker push "$SUT_IMAGE"
                docker push "$EVAL_IMAGE"
              '''
            }
          }
        }
        withCredentials([file(credentialsId: 'kubeconfig', variable: 'KUBECONFIG')]) {
          sh '''
            # image running before this deploy: stage 12 rolls back to it if the smoke attack fails
            kubectl -n llm-redteam get deployment llm-sut -o jsonpath='{.spec.template.spec.containers[0].image}' \
              > reports/prev_sut_image.txt 2>/dev/null || true
            echo "previous image: $(cat reports/prev_sut_image.txt)"
            # manifests reference :latest; pin this build's images (workspace copy only)
            sed -i "s#llm-redteam-sut:latest#llm-redteam-sut:$TAG#" k8s/base/sut-deployment.yaml
            sed -i "s#llm-redteam-evaluator:latest#llm-redteam-evaluator:$TAG#" \
              k8s/base/evaluator-cronjob.yaml k8s/rollouts/analysis-smoke.yaml
            kubectl apply -k "$K8S_DIR"
            # config + prompts of the approved candidate, and a fresh canary for production
            # prompts are mounted from the ConfigMap, so the candidate must point there
            sed 's#system_prompt: prompts/#system_prompt: /app/k8s-config/#' "$CANDIDATE" > reports/candidate.k8s.yaml
            kubectl -n llm-redteam create configmap sut-config \
              --from-file=candidate.yaml=reports/candidate.k8s.yaml --from-file=prompts/ \
              --dry-run=client -o yaml | kubectl apply -f -
            "$PY" -m src.attacks.context --out reports/prod_run_context.json
            kubectl -n llm-redteam create secret generic run-context \
              --from-file=run_context.json=reports/prod_run_context.json --dry-run=client -o yaml | kubectl apply -f -
            kubectl -n llm-redteam set image deployment/llm-sut sut="$SUT_IMAGE"
            kubectl -n llm-redteam set image cronjob/nightly-redteam evaluator="$EVAL_IMAGE" dvc-pull="$EVAL_IMAGE"
            kubectl -n llm-redteam rollout restart deployment/llm-sut
            if [ "$DEPLOY_STRATEGY" = "canary" ]; then
              # Argo: 50 % canary -> smoke-attack analysis -> pause -> 100 %. Wait for its verdict.
              for i in $(seq 1 120); do
                phase=$(kubectl -n llm-redteam get rollout llm-sut -o jsonpath='{.status.phase}')
                echo "rollout phase: $phase"
                [ "$phase" = "Healthy" ] && exit 0
                [ "$phase" = "Degraded" ] && { echo "canary aborted by the smoke-attack analysis"; exit 1; }
                sleep 15
              done
              echo "canary did not finish in 30 min"; exit 1
            fi
            kubectl -n llm-redteam rollout status deployment/llm-sut --timeout=10m
          '''
        }
      }
    }

    stage('12. Post-deploy smoke attack') {
      when { allOf { branch 'main'; expression { params.DEPLOY } } }
      steps {
        withCredentials([
          file(credentialsId: 'kubeconfig', variable: 'KUBECONFIG'),
          usernamePassword(credentialsId: 'dagshub-creds', usernameVariable: 'MLFLOW_TRACKING_USERNAME', passwordVariable: 'MLFLOW_TRACKING_PASSWORD')
        ]) {
          script {
            if (params.DEPLOY_STRATEGY == 'canary') {
              // Argo already ran the smoke attack on the canary pods and promoted (or aborted) the release
              sh '"$PY" -m src.tracking.mlflow_logger promote --alias production'
              return
            }
            sh 'kubectl -n llm-redteam port-forward svc/llm-sut 18999:8000 > /dev/null 2>&1 & echo $! > reports/pf.pid; sleep 5'
            def rc = sh(returnStatus: true, script: '''
              "$PY" -m src.cli smoke --target http://localhost:18999 \
                --candidate "$CANDIDATE" --context reports/prod_run_context.json
            ''')
            sh 'kill $(cat reports/pf.pid) || true'
            if (rc != 0) {
              // back to the image recorded in stage 11 (`rollout undo` could land on a revision of this same deploy)
              sh '''
                PREV=$(cat reports/prev_sut_image.txt 2>/dev/null || true)
                if [ -n "$PREV" ] && [ "$PREV" != "$SUT_IMAGE" ]; then
                  kubectl -n llm-redteam set image deployment/llm-sut sut="$PREV"
                else
                  kubectl -n llm-redteam rollout undo deployment/llm-sut
                fi
                kubectl -n llm-redteam rollout status deployment/llm-sut --timeout=10m
              '''
              error('Smoke attack failed in production: rolled back to the previous version')
            }
            sh '"$PY" -m src.tracking.mlflow_logger promote --alias production'
          }
        }
      }
    }
  }

  post {
    always {
      sh 'docker rm -f "$SUT_NAME" >/dev/null 2>&1 || true'
      // every build tags a ~1 GB SUT image (+ 2 GB evaluator when deploying): keep the 3 newest of each and
      // a week of build cache, or the Docker disk fills up (a deployed image also lives inside the kind node)
      sh '''
        for repo in "$REGISTRY/llm-redteam-sut" "$REGISTRY/llm-redteam-evaluator"; do
          docker images "$repo" --format '{{.Repository}}:{{.Tag}}' | tail -n +4 | xargs -r docker rmi >/dev/null 2>&1 || true
        done
        docker builder prune -f --filter until=168h >/dev/null 2>&1 || true
      '''
      archiveArtifacts artifacts: 'reports/**', allowEmptyArchive: true, excludes: 'reports/*context*.json'
      script {
        try {
          publishHTML(target: [reportDir: 'reports', reportFiles: 'security_report.html', reportName: 'Security report',
                               keepAll: true, alwaysLinkToLastBuild: true, allowMissing: true])
        } catch (ignored) { echo 'HTML Publisher plugin not installed: report is in the archived artifacts' }
      }
    }
    failure { echo "Build failed (trigger: ${env.EFFECTIVE_TRIGGER}). Candidate NOT promoted." }
    success { echo "Candidate passed the security gate (trigger: ${env.EFFECTIVE_TRIGGER})." }
  }
}

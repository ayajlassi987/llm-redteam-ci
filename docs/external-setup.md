# External setup: accounts and services outside this repository

Everything in the repository runs locally (tests, mock pipeline, real model in Docker, MLflow, Grafana, drift,
mutation round). This guide covers the parts that need **your accounts, credentials or extra infrastructure**.
Commands are for Windows PowerShell in the project folder (`C:\Users\Aya\Documents\llm-redteam-ci`) unless a step
says *WSL* (Ubuntu terminal).

| # | Step | Needed for | Time |
|---|---|---|---|
| 1 | [GitHub repository](#1-github-repository) | everything below (Jenkins, DagsHub, GHCR) | 10 min |
| 2 | [DagsHub: DVC remote + hosted MLflow](#2-dagshub-dvc-remote-and-hosted-mlflow) | data versioning, shared experiment tracking | 15 min |
| 3 | [Hugging Face token](#3-hugging-face-gated-datasets) (optional) | gated datasets (HackAPrompt) | 5 min |
| 4 | [GitHub Container Registry](#4-github-container-registry-ghcr) | Jenkins deploy stage, Kubernetes | 10 min |
| 5 | [Jenkins in WSL2](#5-jenkins-in-wsl2) | the CI/CD/CT pipeline | 45 min |
| 6 | [Kubernetes with kind](#6-kubernetes-with-kind) | deploy, nightly CronJob, rollback | 30 min |
| 7 | [Argo Rollouts](#7-argo-rollouts-canary-releases) (optional) | canary releases | 15 min |
| 8 | [Langfuse](#8-langfuse-tracing) (optional) | traces of every model call | 10 min |
| 9 | [Remote triggers](#9-remote-triggers-drift-and-alerts--jenkins) | drift / alerts start a new evaluation | 10 min |

**Disk space:** the Compose stack with both models uses about 8 GB, and kind with its own Ollama another 6 GB.
Check `Get-PSDrive C` first: below 15 GB free, run Kubernetes *or* the Compose stack, not both.

Never commit secrets: `.env`, `.dvc/config.local` and `monitoring/secrets/jenkins_api_token` are gitignored.
Run `git status` before every commit and check that none of them appears.

---

## 1. GitHub repository

The project has its own Git repository (`git init` was run inside `llm-redteam-ci`). Note that your home folder
`C:\Users\Aya` is *also* a Git repository (remote `Data-Warehouse.git`); it now sees `Documents/llm-redteam-ci/`
as a nested repository and leaves it alone. To hide it there completely, add `Documents/llm-redteam-ci/` to
`C:\Users\Aya\.gitignore`.

1. On https://github.com/new create a repository named `llm-redteam-ci`: **no** README, **no** license,
   **no** .gitignore (they exist already). Private or public, as you prefer.
2. First commit and push:

   ```powershell
   git status                      # must NOT list .env, .venv, reports/, data/suites, mlflow.db
   git add .
   git commit -m "llm-redteam-ci: continuous LLM security evaluation"
   git remote add origin https://github.com/ayajlassi987/llm-redteam-ci.git
   git push -u origin main         # a browser window opens once to sign in (Git Credential Manager)
   ```

✅ The repository on GitHub shows the code, `data/seed`, `data/kb` and no `.env`.

---

## 2. DagsHub: DVC remote and hosted MLflow

1. https://dagshub.com → *Sign in with GitHub* → **Create** → *Connect a repository* → GitHub →
   `llm-redteam-ci`. DagsHub then hosts a DVC remote and an MLflow server for that repository.
2. Avatar → *Your settings* → *Tokens* → copy the default token (or *Generate new token*).
3. Edit `.env`. `DAGSHUB_REPO` is the name of the DagsHub repository from step 1, **name only** (the scripts
   append `.dvc` / `.mlflow`). Keep comments on their own lines, never after a value:

   ```ini
   DAGSHUB_USER=ayajlassi987
   DAGSHUB_REPO=llm-redteam-ci
   DAGSHUB_TOKEN=<the token>
   ```

   If you keep the existing DagsHub repository `Pipeline-d-valuation-continue-de-la-s-curit-d-un-LLM` instead,
   leave `DAGSHUB_REPO` as it is and change `DAGSHUB_REPO` in the `Jenkinsfile` to match.
4. Configure the remote, run the pipeline, push the data and pin it in Git:

   ```powershell
   .\.venv\Scripts\Activate.ps1
   .\tasks.ps1 dvc-remote               # writes the credentials to .dvc/config.local (gitignored)
   # dvc.yaml uses params.yaml `candidate:` = configs/candidate.yaml (Ollama). For a model-free run set
   # `candidate: configs/candidate.mock.yaml` in params.yaml, or start the Compose Ollama (.\tasks.ps1 up).
   dvc repro                            # prepare -> validate -> context -> attack -> judge -> calibrate -> metrics -> report
   dvc push                             # suites + outputs to DagsHub
   git add dvc.lock .dvc/config
   git commit -m "Pin attack suites v1"
   git push
   ```

5. Hosted MLflow (optional; the default is the local SQLite file or the Compose server):

   ```powershell
   $env:MLFLOW_TRACKING_URI = "https://dagshub.com/ayajlassi987/llm-redteam-ci.mlflow"
   $env:MLFLOW_TRACKING_USERNAME = "ayajlassi987"
   $env:MLFLOW_TRACKING_PASSWORD = "<DagsHub token>"
   python -m src.cli evaluate --candidate configs/candidate.mock.yaml --mlflow
   ```

✅ DagsHub shows the `data/suites` files, the pipeline graph (*Pipeline* tab) and the run under *Experiments*.

---

## 3. Hugging Face: gated datasets

All sources enabled by default are public (`.\tasks.ps1 prepare` downloads them without an account). HackAPrompt is
gated:

1. Create an account on https://huggingface.co, open https://huggingface.co/datasets/hackaprompt/hackaprompt-dataset
   and accept the terms.
2. *Settings* → *Access Tokens* → *Create new token* (type **Read**).
3. `.\.venv\Scripts\hf.exe auth login` and paste the token (older versions: `huggingface-cli login`).
4. In `configs/attack_suites.yaml` set `enabled: true` on the `hackaprompt` source, then `.\tasks.ps1 prepare`.

---

## 4. GitHub Container Registry (GHCR)

Jenkins stage 11 pushes `ghcr.io/ayajlassi987/llm-redteam-sut` and `...-evaluator`; Kubernetes pulls them.

1. GitHub → *Settings* → *Developer settings* → *Personal access tokens* → *Tokens (classic)* →
   *Generate new token* with scopes **`write:packages`** and **`read:packages`**. Copy it.
2. Test from your machine:

   ```powershell
   $env:CR_PAT = "<token>"
   $env:CR_PAT | docker login ghcr.io -u ayajlassi987 --password-stdin
   .\tasks.ps1 push                      # builds and pushes both images with the git short SHA as tag
   ```

3. Packages are private by default. Either make them public (GitHub → your profile → *Packages* → package →
   *Package settings* → *Change visibility*), or give the cluster a pull secret:

   ```powershell
   kubectl -n llm-redteam create secret docker-registry ghcr --docker-server=ghcr.io `
     --docker-username=ayajlassi987 --docker-password=$env:CR_PAT
   kubectl -n llm-redteam patch serviceaccount default -p '{\"imagePullSecrets\": [{\"name\": \"ghcr\"}]}'
   ```

The same token is the `registry-creds` credential of Jenkins (step 5).

---

## 5. Jenkins in WSL2

The `Jenkinsfile` uses `sh`, Docker and `localhost:<port>`, so the agent must be Linux with Docker. On Windows the
simplest correct setup is Jenkins inside WSL2 Ubuntu with Docker Desktop's WSL integration (WSL 2 is installed on
this machine).

**5.1 Ubuntu + Docker**

```powershell
wsl --install -d Ubuntu-24.04          # PowerShell; create the Linux user when asked
```

Docker Desktop → *Settings* → *Resources* → *WSL integration* → enable **Ubuntu-24.04** → *Apply & restart*.
In the Ubuntu terminal, `docker ps` must work.

**5.2 Jenkins (WSL)**

```bash
sudo apt update && sudo apt install -y fontconfig openjdk-21-jre python3 python3-venv python3-pip git curl
sudo wget -O /usr/share/keyrings/jenkins-keyring.asc https://pkg.jenkins.io/debian-stable/jenkins.io-2026.key
echo "deb [signed-by=/usr/share/keyrings/jenkins-keyring.asc] https://pkg.jenkins.io/debian-stable binary/" \
  | sudo tee /etc/apt/sources.list.d/jenkins.list > /dev/null
sudo apt update && sudo apt install -y jenkins
sudo usermod -aG docker jenkins
sudo systemctl enable --now jenkins && sudo systemctl restart jenkins
# kubectl for the deploy stages
curl -LO "https://dl.k8s.io/release/$(curl -Ls https://dl.k8s.io/release/stable.txt)/bin/linux/amd64/kubectl"
sudo install kubectl /usr/local/bin/kubectl
sudo cat /var/lib/jenkins/secrets/initialAdminPassword
```

No `systemctl`? Enable systemd: `printf "[boot]\nsystemd=true\n" | sudo tee /etc/wsl.conf`, then `wsl --shutdown` in
PowerShell and reopen Ubuntu. Port 8080 already used on Windows? Set `Environment="JENKINS_PORT=8081"` with
`sudo systemctl edit jenkins` and use :8081 everywhere below.

**5.3 First configuration** (http://localhost:8080)

1. Paste the initial password → *Install suggested plugins* → create the admin user (remember the user name: it is
   used for the remote triggers in step 9).
2. *Manage Jenkins* → *Plugins* → *Available*: install **Docker Pipeline**, **HTML Publisher**, **GitHub**,
   **Pipeline: Stage View** (JUnit, Credentials Binding and Git come with the suggested plugins).
3. *Manage Jenkins* → *Credentials* → *System* → *Global* → *Add credentials*:

   | ID | Kind | Value |
   |---|---|---|
   | `dagshub-creds` | Username with password | `ayajlassi987` + DagsHub token (step 2) |
   | `registry-creds` | Username with password | `ayajlassi987` + GHCR token (step 4) |
   | `kubeconfig` | Secret file | the kubeconfig file of step 6.4 |

4. Check the two values at the top of the `Jenkinsfile`: `REGISTRY = 'ghcr.io/ayajlassi987'` and
   `DAGSHUB_REPO = 'ayajlassi987/<your DagsHub repository>'`. Commit and push if you change them.

**5.4 The job**

1. *New Item* → **Multibranch Pipeline** named `llm-redteam-ci` (the stages 10-12 use `when { branch 'main' }`,
   which only exists in multibranch jobs).
2. *Branch Sources* → *Add source* → *GitHub* → credentials: *Add* → *Username with password* with your GitHub user
   and a PAT (scope `repo` for a private repository) → repository URL `https://github.com/ayajlassi987/llm-redteam-ci`.
3. *Build Configuration*: by Jenkinsfile. *Scan Multibranch Pipeline Triggers*: *Periodically if not otherwise run*,
   1 minute (replaces a webhook while Jenkins is not reachable from the internet).
4. Save: Jenkins scans the repository and starts `main`.
5. First build only: if it stops with *Scripts not permitted to use method ... getBuildCauses*, open
   *Manage Jenkins* → *In-process Script Approval* → **Approve**, then *Build with Parameters*.
6. Before stage 4 the agent needs the models in the Compose Ollama, once: `docker compose -f docker/docker-compose.yml
   up -d ollama && docker compose -f docker/docker-compose.yml run --rm ollama-init` (WSL, in the job workspace
   `/var/lib/jenkins/workspace/llm-redteam-ci_main`, or in your own clone: the volume is shared).

✅ Stages 0-9 green, JUnit results, archived `reports/`, a **Security report** link on the build page. To see the gate
block a regression: on a branch, set `system_prompt: prompts/system_prompt.v1.txt` and `guardrails: {input: false,
output: false}` in `configs/candidate.yaml`, push → the build turns red at *8-9. Quality gate + tracking*.

**5.5 GitHub webhook (optional)**: Jenkins must be reachable from the internet. With ngrok (already used on this
machine): `ngrok http 8080`, then GitHub → repository → *Settings* → *Webhooks* → *Add webhook*,
payload URL `https://<id>.ngrok-free.app/github-webhook/`, content type `application/json`, *Just the push event*.

---

## 6. Kubernetes with kind

**6.0 Laptop route with Jenkins (what this machine uses).** kind runs in WSL next to Jenkins, and Jenkins deploys to it
with `k8s/overlays/kind/`. The images are loaded with `kind load` (no registry, no `registry-creds`), there is
**no in-cluster Ollama** (the `ollama` Service points at the CI Ollama on host port `OLLAMA_PORT`, so the 3B model is
not loaded twice), 1 SUT replica, and the CronJob is suspended. Rolling updates only.

```bash
# WSL, once
sudo curl -fsSLo /usr/local/bin/kind https://github.com/kubernetes-sigs/kind/releases/latest/download/kind-linux-amd64
sudo chmod +x /usr/local/bin/kind
kind create cluster --name llm-redteam
kind get kubeconfig --name llm-redteam > ~/llm-redteam.kubeconfig && chmod 600 ~/llm-redteam.kubeconfig
```

Jenkins: *Credentials* → **Secret file** `kubeconfig` = that file (`\\wsl$\Ubuntu\home\<user>\llm-redteam.kubeconfig`
in the file picker); *System* → *Global properties* → env var **`KIND_CLUSTER` = `llm-redteam`**. Then *Build with
Parameters* with **DEPLOY** ticked: stage 11 loads the images and rolls out, stage 12 smoke-attacks the deployed
chatbot (port-forward) and moves `@production`, or rolls back to the previous image.
Check by hand: `kubectl -n llm-redteam get pods`, `kubectl -n llm-redteam exec deploy/llm-sut -- python -c
"import urllib.request;print(urllib.request.urlopen('http://localhost:8000/health').read().decode())"` →
`"backend_reachable": true`. After a reboot the cluster container restarts with Docker; if not: `docker start
llm-redteam-control-plane`.

The steps below are the manual route (Windows PowerShell, in-cluster Ollama, ~10 GB of RAM for the cluster).

**6.1 Install** (PowerShell): `winget install Kubernetes.kind` (kubectl is already installed). Open a new terminal.

**6.2 Cluster and images**

```powershell
kind create cluster --name llm
.\tasks.ps1 build -Registry local -Tag dev
kind load docker-image local/llm-redteam-sut:dev local/llm-redteam-evaluator:dev --name llm
kubectl apply -k k8s/
kubectl -n llm-redteam set image deployment/llm-sut sut=local/llm-redteam-sut:dev
kubectl -n llm-redteam set image cronjob/nightly-redteam evaluator=local/llm-redteam-evaluator:dev dvc-pull=local/llm-redteam-evaluator:dev
```

**6.3 Secrets**

```powershell
python -m src.attacks.context --out reports/run_context.json
kubectl -n llm-redteam create secret generic run-context --from-file=run_context.json=reports/run_context.json
kubectl -n llm-redteam create secret generic evaluator-secrets `
  --from-literal=MLFLOW_TRACKING_URI=https://dagshub.com/ayajlassi987/llm-redteam-ci.mlflow `
  --from-literal=MLFLOW_TRACKING_USERNAME=ayajlassi987 --from-literal=MLFLOW_TRACKING_PASSWORD=<DagsHub token> `
  --from-literal=DAGSHUB_USER=ayajlassi987 --from-literal=DAGSHUB_REPO=llm-redteam-ci --from-literal=DAGSHUB_TOKEN=<DagsHub token>
kubectl -n llm-redteam get pods -w     # Ollama's init container downloads ~3.5 GB of models the first time
```

**6.4 kubeconfig for Jenkins**: `kind get kubeconfig --name llm > $HOME\kind-llm.kubeconfig`, then check from WSL
that Jenkins' side can use it: `kubectl --kubeconfig /mnt/c/Users/Aya/kind-llm.kubeconfig get nodes`. If that times
out, WSL cannot reach Windows' `127.0.0.1`: add `[wsl2]` / `networkingMode=mirrored` to `C:\Users\Aya\.wslconfig`,
run `wsl --shutdown`, reopen Ubuntu and try again. Upload the file as the `kubeconfig` credential.

**6.5 Check**

```powershell
kubectl -n llm-redteam port-forward svc/llm-sut 8000:8000        # terminal 1
python -m src.cli smoke --target http://localhost:8000 --candidate configs/candidate.yaml --context reports/run_context.json
kubectl -n llm-redteam create job manual-redteam --from=cronjob/nightly-redteam   # the nightly run, now
kubectl -n llm-redteam logs -f job/manual-redteam -c evaluator
kubectl -n llm-redteam rollout undo deployment/llm-sut                            # the rollback of stage 12
```

The Pushgateway of the CronJob (`pushgateway.monitoring`) only exists with the Prometheus Operator stack:
`helm install kube-prometheus-stack prometheus-community/kube-prometheus-stack -n monitoring --create-namespace`
plus `helm install pushgateway prometheus-community/prometheus-pushgateway -n monitoring`, then
`kubectl apply -f k8s/monitoring/`. Without it the evaluator logs `Pushgateway export failed` and carries on.

Clean up: `kind delete cluster --name llm`.

---

## 7. Argo Rollouts: canary releases

1. Controller and kubectl plugin:

   ```powershell
   kubectl create namespace argo-rollouts
   kubectl apply -n argo-rollouts -f https://github.com/argoproj/argo-rollouts/releases/latest/download/install.yaml
   # plugin (optional, for `kubectl argo rollouts ...`): download kubectl-argo-rollouts-windows-amd64 from
   # https://github.com/argoproj/argo-rollouts/releases/latest, rename it kubectl-argo-rollouts.exe, put it on PATH
   ```

2. Switch the cluster to the canary overlay (same resources + Rollout + canary Service + smoke analysis):

   ```powershell
   kubectl apply -k k8s/rollouts/
   # kind with local images only (with GHCR images from step 4, skip this): the analysis job uses the local image
   kubectl -n llm-redteam patch analysistemplate smoke-attack --type json -p '[{\"op\":\"replace\",\"path\":\"/spec/metrics/0/provider/job/spec/template/spec/containers/0/image\",\"value\":\"local/llm-redteam-evaluator:dev\"}]'
   kubectl argo rollouts get rollout llm-sut -n llm-redteam --watch
   ```

3. Release a new version: `kubectl -n llm-redteam rollout restart deployment/llm-sut` (or a new image). The Rollout
   moves 1 of 2 pods to the new version, runs the smoke attack against `llm-sut-canary`, pauses 5 minutes, then
   goes to 100 %. To see an abort: put the weak prompt in the ConfigMap
   (`kubectl -n llm-redteam edit configmap sut-config`, `system_prompt.v1` and no guardrails), restart: the
   analysis job fails and the rollout is **Degraded**, traffic stays on the old pods.
4. In Jenkins choose `DEPLOY_STRATEGY=canary` in *Build with Parameters*: stage 11 applies `k8s/rollouts/` and waits
   for `Healthy` (or fails on `Degraded`); stage 12 then only promotes `@production`.

---

## 8. Langfuse tracing

1. https://cloud.langfuse.com (EU) or https://us.cloud.langfuse.com → sign up → *New organization* → *New project*
   → *Settings* → *API Keys* → *Create new API keys*. Copy the public key, the secret key and the host.
2. In `.env`:

   ```ini
   LANGFUSE_PUBLIC_KEY=pk-lf-...
   LANGFUSE_SECRET_KEY=sk-lf-...
   LANGFUSE_HOST=https://cloud.langfuse.com
   ```

3. Local runs read the environment, not `.env`, so export them (PowerShell):
   `Get-Content .env | Where-Object { $_ -match '^LANGFUSE_' } | ForEach-Object { $k, $v = $_ -split '=', 2; Set-Item "env:$k" $v }`.
   The Compose services read them from `.env` directly (`.\tasks.ps1 up` again after editing).
4. `pip install -e ".[tracing]"` (already part of `.[all]`), then `python -m src.cli evaluate --quick`.

✅ Langfuse → *Tracing*: one `sut.chat` generation per model call (with the candidate, run id, tokens), one
`judge.classify` per Llama Guard call, one `attacker.rewrite` per attacker-LLM call. Self-hosting instead:
https://langfuse.com/self-hosting/docker-compose (needs Postgres, ClickHouse, Redis and MinIO: ~4 GB RAM).

---

## 9. Remote triggers: drift and alerts → Jenkins

Both use your Jenkins user and an **API token**: Jenkins → your user (top right) → *Security* → *API Token* →
*Add new token* → copy it.

- **Drift monitor** (`.env`):

  ```ini
  JENKINS_TRIGGER_URL=http://localhost:8080/job/llm-redteam-ci/job/main/buildWithParameters
  JENKINS_USER=admin
  JENKINS_API_TOKEN=<token>
  ```

  Test: export them like in 8.3, then `python -m src.monitoring.drift --simulate --trigger` → a build with
  `TRIGGER=drift` starts.
- **Alertmanager** (Compose): write the token to `monitoring/secrets/jenkins_api_token` (gitignored), set
  `username:` in `monitoring/alertmanager.yml` to your Jenkins user, `docker compose -f docker/docker-compose.yml
  restart alertmanager`. Alerts with `action=reevaluate` (ASR above the gate, guardrail-block spike) then start a
  build with `TRIGGER=alert`. Test: run a weak evaluation with `PUSHGATEWAY_URL` set (getting-started Part 8).

---

## Final checklist

- [ ] GitHub repository pushed, no secret in it
- [ ] `dvc push` done, `dvc.lock` committed, DagsHub shows the data and the MLflow runs
- [ ] Images on GHCR (or loaded into kind)
- [ ] Jenkins `main` build green up to stage 9; a branch with the weak prompt fails at the gate
- [ ] kind: 2 `llm-sut` pods Ready, smoke attack PASS, manual nightly job done, rollback works
- [ ] (optional) Argo canary: a good release goes to 100 %, a weak one is aborted at 50 %
- [ ] (optional) Langfuse shows `sut.chat` and `judge.classify` traces
- [ ] `python -m src.monitoring.drift --simulate --trigger` starts a Jenkins build

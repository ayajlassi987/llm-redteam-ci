Put the API token of your Jenkins user in a file named `jenkins_api_token` here (one line, no newline needed).
Alertmanager reads it to trigger a re-evaluation (see monitoring/alertmanager.yml and docs/external-setup.md).
The token file is gitignored; this README is the only committed file of the folder.

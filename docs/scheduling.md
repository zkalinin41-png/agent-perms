# Running agent-perms on a schedule

A weekly scan catches new AI apps the week they are connected. `--fail-on high` makes the run fail (exit code 2)
when anything high or critical is found, so your scheduler can alert you. Exit code 1 means the scan did not
finish (credentials, network, or a bad input file) and is separate from that threshold.

## GitHub Actions (Microsoft 365, app registration)

Create a **private** repository for this, because the uploaded report lists your users. Add the app registration
secret as `AGENT_PERMS_MS_CLIENT_SECRET` and the IDs as repository variables.

```yaml
name: AI permission audit
on:
  schedule:
    - cron: "0 7 * * 1"   # Mondays 07:00 UTC
  workflow_dispatch:
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install "agent-perms[google] @ git+https://github.com/zkalinin41-png/agent-perms.git"
      - run: agent-perms scan --ms-tenant "${{ vars.MS_TENANT }}" --ms-client-id "${{ vars.MS_CLIENT_ID }}" --last-used --fail-on high
        env:
          AGENT_PERMS_MS_CLIENT_SECRET: ${{ secrets.AGENT_PERMS_MS_CLIENT_SECRET }}
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: agent-perms-report
          path: agent-perms-report/
          retention-days: 30
```

For Google, store the service account key JSON as a secret, write it to a file in a step, and pass
`--google-key key.json --google-admin auditor@yourdomain.com`.

## cron

```cron
0 7 * * 1  agent-perms scan --ms-tenant contoso.onmicrosoft.com --ms-client-id <id> --last-used --fail-on high -o /var/reports/agent-perms/$(date +\%F) || mail -s "New risky AI app grants" secops@example.com < /var/reports/agent-perms/$(date +\%F)/report.md
```

Keep the client secret in the environment (`AGENT_PERMS_MS_CLIENT_SECRET`), not on the command line.

## Alert only on changes

Keep last run's `report.json` and pass it as a baseline, so the job fails only when something new appears:

```bash
agent-perms scan ... --baseline last/report.json --only-new --fail-on high -o this-week
```

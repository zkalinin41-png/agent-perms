# Contributing

Thanks for helping. The most useful contributions are small:

1. **Catalog entries.** Add an AI app or agent platform to [`agent_perms/data/ai_apps.json`](agent_perms/data/ai_apps.json):
   a name pattern, and if you have seen it in your own tenant, its Google OAuth client ID or Entra appId.
   Only add IDs you have verified. Never paste data that identifies your organization or users.
2. **Scope risk corrections.** Edit [`agent_perms/data/scopes.json`](agent_perms/data/scopes.json). Explain the change in the PR.
3. **Bug reports** with the command you ran and the error. Strip tenant IDs, emails and tokens first.

## Development

```bash
git clone https://github.com/zkalinin41-png/agent-perms.git
cd agent-perms
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev,google]"
pytest
agent-perms scan --demo
```

If you change console output, regenerate the README image with `python scripts/render_demo.py`.

## Ground rules

- The scanner stays read-only. Revoking is always a generated script the admin reviews and runs.
- Keep dependencies minimal (`requests`, optional `google-auth`).

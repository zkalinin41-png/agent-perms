# Setup

agent-perms only reads. The credentials below never need write access unless you choose to run the generated
revoke scripts, which use their own tools (GAM and Microsoft Graph PowerShell) and their own sign-in.

## Microsoft 365 / Entra ID

### Option A: Azure CLI token (interactive, two minutes)

1. Sign in with an account that has the **Global Reader** role (Global Administrator also works, but is more than you need).
2. Get a Microsoft Graph token and run the scan:

   ```bash
   az login --allow-no-subscriptions
   export AGENT_PERMS_MS_TOKEN=$(az account get-access-token --resource-type ms-graph --query accessToken -o tsv)
   agent-perms scan
   ```

The token lasts about an hour.

### Option B: App registration (unattended runs)

1. Entra admin center > App registrations > New registration. Name it `agent-perms`, single tenant, no redirect URI.
2. API permissions > Add > Microsoft Graph > **Application permissions** > `Directory.Read.All`.
   (Narrower alternative: `Application.Read.All`, `DelegatedPermissionGrant.Read.All`, `User.ReadBasic.All`.)
3. Grant admin consent. This needs Privileged Role Administrator or Global Administrator.
4. Certificates & secrets > New client secret.
5. Run:

   ```bash
   export AGENT_PERMS_MS_CLIENT_SECRET='<secret>'
   agent-perms scan --ms-tenant <tenant-id-or-domain> --ms-client-id <application-id>
   ```

### Optional: last-use dates (`--last-used`)

Add the `AuditLog.Read.All` permission (application permission for an app registration). With Azure CLI, the
signed-in user also needs Reports Reader, Security Reader or Security Administrator. This reads
`GET /beta/reports/servicePrincipalSignInActivities`, a beta Graph API. If it is refused, the scan still
completes and just skips last-use dates.

### What is read

| Call | Why |
|---|---|
| `GET /servicePrincipals` | every enterprise app; Microsoft's own first-party apps and managed identities are skipped |
| `GET /oauth2PermissionGrants` | delegated permissions, per user or admin-consented for all users |
| `GET /servicePrincipals/{id}/appRoleAssignments` | application permissions (no signed-in user) |
| `GET /users` | to show user names instead of object IDs |

## Google Workspace

Google has no read-only API key for this, so the scan uses a service account that impersonates an admin.

1. In Google Cloud console, create (or pick) a project and enable the **Admin SDK API**.
2. IAM & Admin > Service accounts > Create. No project roles are needed. Open it > Keys > Add key > JSON.
   Note its numeric **Client ID** (on the Details tab).
3. In the Google Admin console (as a super admin): Security > Access and data control > API controls >
   **Manage domain-wide delegation** > Add new. Paste the Client ID and these two scopes, comma-separated:

   ```
   https://www.googleapis.com/auth/admin.directory.user.readonly,https://www.googleapis.com/auth/admin.directory.user.security
   ```

   The second scope's name says "security", but agent-perms only calls `tokens.list` with it. It never calls `tokens.delete`.
4. Pick the admin to impersonate. A super admin works. For least privilege, create a custom admin role with
   Admin API privileges *Users > Read* and *Security > User Security Management* and assign it to a dedicated account.
5. Run:

   ```bash
   pip install "agent-perms[google]"
   agent-perms scan --google-key sa-key.json --google-admin auditor@yourdomain.com
   ```

Optional, for `--last-used`: add a third scope to the same delegation entry,
`https://www.googleapis.com/auth/admin.reports.audit.readonly`. agent-perms then reads the OAuth token audit
log (about 180 days of history) to find each app's most recent API call. The impersonated admin also needs the
*Reports* admin privilege.

Keep the key file out of git and delete it when you are done if this is a one-off audit.

### What is read

| Call | Why |
|---|---|
| `GET admin/directory/v1/users?customer=my_customer` | every active user |
| `GET admin/directory/v1/users/{user}/tokens` | the third-party OAuth tokens that user granted, with client ID, app name and scopes |
| `GET admin/reports/v1/activity/users/all/applications/token` | only with `--last-used`: newest API call per app |

### No API setup: use GAM

If you already run [GAM](https://github.com/GAM-team/GAM):

```bash
gam all users print tokens > tokens.csv
agent-perms scan --from-gam-csv tokens.csv
```

## Large tenants

Requests run in parallel (`--workers`, default 8) and retry automatically with backoff when Google or Microsoft
throttle (HTTP 429, 5xx, Google `rateLimitExceeded`). Google reads one tokens call per user, so a 5,000-user
domain takes a few minutes. If you hit quota errors, lower `--workers`. Use `--save-raw grants.json` once and
`--from-raw grants.json` to re-run the analysis without calling the APIs again.

## Running the revoke scripts

- `revoke-google.sh` uses [GAM](https://github.com/GAM-team/GAM). Install GAM, run `gam oauth create` as an
  admin, review the script, then run it.
- `revoke-m365.ps1` uses the Microsoft Graph PowerShell SDK (`Install-Module Microsoft.Graph`). It signs in with
  `DelegatedPermissionGrant.ReadWrite.All` and `AppRoleAssignment.ReadWrite.All`. Cloud Application Administrator
  can remove most grants. Removing application permissions on Microsoft Graph may need Privileged Role Administrator.

Revoking does not stop a user from connecting the app again. To make it stick:

- Google: Admin console > Security > Access and data control > API controls > Manage third-party app access >
  set the app to **Blocked** (or restrict all unconfigured apps).
- Microsoft: disable the enterprise app (`Update-MgServicePrincipal -ServicePrincipalId <id> -AccountEnabled:$false`)
  or restrict user consent in Enterprise apps > Consent and permissions.

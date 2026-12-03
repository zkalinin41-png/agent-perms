from agent_perms.providers import google, microsoft


class FakeResp:
    def __init__(self, data, status=200):
        self._data, self.status_code = data, status
        self.ok = status < 400
        self.text = str(data)

    def json(self):
        return self._data

    def raise_for_status(self):
        if not self.ok:
            raise RuntimeError(self.status_code)


class FakeSession:
    def __init__(self, routes):
        self.routes, self.calls = routes, []

    def get(self, url, params=None, timeout=None):
        self.calls.append((url, dict(params or {})))
        key = url
        if params and "pageToken" in params:
            key = url + "#" + params["pageToken"]
        return FakeResp(*self.routes[key]) if isinstance(self.routes[key], tuple) else FakeResp(self.routes[key])


def test_google_collect_paginates_and_maps_tokens():
    B = google.BASE
    s = FakeSession({
        f"{B}/users": {"users": [{"primaryEmail": "a@x.com"}], "nextPageToken": "p2"},
        f"{B}/users#p2": {"users": [{"primaryEmail": "b@x.com"}]},
        f"{B}/users/a@x.com/tokens": {"items": [{"clientId": "c1", "displayText": "ChatGPT", "scopes": ["openid"]}]},
        f"{B}/users/b@x.com/tokens": {},
    })
    grants = google.collect(google.GoogleClient(s))
    assert len(grants) == 1
    g = grants[0]
    assert (g.user, g.app_id, g.app_name, g.scopes) == ("a@x.com", "c1", "ChatGPT", ["openid"])
    assert s.calls[0][1]["customer"] == "my_customer"


def test_microsoft_collect_delegated_and_app_only():
    G = microsoft.GRAPH
    sps = [
        {"id": "sp-graph", "appId": "00000003-0000-0000-c000-000000000000", "displayName": "Microsoft Graph",
         "appOwnerOrganizationId": "f8cdef31-a31e-4b4a-93e4-5f571e91255a", "servicePrincipalType": "Application"},
        {"id": "sp-ai", "appId": "app-ai", "displayName": "ChatGPT", "appOwnerOrganizationId": "other",
         "servicePrincipalType": "Application", "publisherName": "OpenAI",
         "verifiedPublisher": {"verifiedPublisherId": "123"}},
        {"id": "sp-mi", "appId": "mi", "displayName": "managed", "servicePrincipalType": "ManagedIdentity"},
    ]
    s = FakeSession({
        f"{G}/servicePrincipals": {"value": sps},
        f"{G}/oauth2PermissionGrants": {"value": [
            {"id": "g1", "clientId": "sp-ai", "consentType": "Principal", "principalId": "u1",
             "resourceId": "sp-graph", "scope": "Files.Read.All User.Read"},
            {"id": "g2", "clientId": "sp-graph", "consentType": "AllPrincipals", "resourceId": "sp-graph", "scope": "x"},
        ]},
        f"{G}/users": {"value": [{"id": "u1", "userPrincipalName": "ana@contoso.com"}]},
        f"{G}/servicePrincipals/sp-ai/appRoleAssignments": {"value": [
            {"id": "a1", "appRoleId": "r1", "resourceId": "sp-graph", "resourceDisplayName": "Microsoft Graph"}]},
        f"{G}/servicePrincipals/sp-graph": {"appRoles": [{"id": "r1", "value": "Mail.Read"}]},
    })
    grants = microsoft.collect(microsoft.GraphClient(s))
    assert len(grants) == 2
    d, a = grants
    assert (d.user, d.scopes, d.consent, d.grant_id, d.verified_publisher) == (
        "ana@contoso.com", ["Files.Read.All", "User.Read"], "user", "g1", True)
    assert (a.scopes, a.consent, a.grant_id, a.sp_id) == (["Mail.Read"], "app-only", "a1", "sp-ai")

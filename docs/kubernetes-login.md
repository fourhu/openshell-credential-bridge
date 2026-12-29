# Use an LDAP-backed Kubernetes token in a sandbox

The Bridge signs in to an HTTPS service that already issues bearer tokens for
your cluster. It reads the password from Vault KV v2 through the workspace
Broker. It runs no exec plugin and needs no kubeconfig. The sandbox uses a
`KUBE_TOKEN` placeholder for inspected requests to the API server.

## Check the login service

The Bridge sends a JSON POST to the full `refresh.token_url`. The default request matches
this example. The password shown here stands for the value fetched at login.

```json
{
  "username": "team-a-reader",
  "password": "<value from Vault>",
  "audience": "https://api.example.com:6443"
}
```

Set `api_server_field` to `apiServer`, `api_server` or `server` if the service uses
one of those names instead of `audience`. Only the login service receives the
password. The Bridge sends no password to the Kubernetes API.

The service must return HTTP 2xx and a JSON object of at most 64 KiB.
The Bridge accepts either of these formats.

- A `token` or `access_token` string with positive integer `expires_in` (seconds)
  or an RFC 3339 `expires_at` or `expirationTimestamp`. If the response gives
  several deadlines, the earliest wins. For example,
  `{"access_token":"example-token","expires_in":3600}`.
- A Kubernetes [ExecCredential](https://kubernetes.io/docs/reference/access-authn-authz/authentication/#client-go-credential-plugins)
  with `apiVersion: client.authentication.k8s.io/v1` or `v1beta1`,
  `kind: ExecCredential`, `status.token` and `status.expirationTimestamp`.

A bare token has no reliable refresh deadline. The Bridge rejects missing,
expired or over-30-day lifetimes. It never infers expiry from JWT claims.

## Enable discovery once

Set `kubernetesLogin.enabled: true` in the [Bridge values](../charts/openshell-credential-bridge/examples/kubernetes-login-values.yaml).
Use the [Helm installation steps](../charts/openshell-credential-bridge/README.md)
with a Bridge image built with this feature. Enable the workspace Broker,
external credential driver, Gateway CredentialRuntime and local Gateway client
mTLS. Keep your existing storage key and workspace list. The login works
independently of `privateKeyJWT.enabled` and `broker.checkInterval`.

Remove the old `kubernetesLogins` list if you tried the earlier development
build. The Bridge rejects that key. After this initial rollout, you can add
clusters in configured workspaces without a Helm update or Bridge restart.

## Store the password in Vault

Store only the LDAP password in the Vault KV v2 field named by `password_ref`.
For `hcv:secret/data/team-a/ldap#password`, use the `password` field at
`team-a/ldap` under the `secret` mount. The Bridge reads this field under
the Provider's workspace identity.

The Profile's `refresh.token_url` is the sole login destination. Changing
it triggers a new login on the next discovery without a Vault update.
The Bridge requires HTTPS and rejects redirects. Restrict Profile and
Provider edits to trusted operators. A Profile editor can direct the
password to another HTTPS service. Limit the workspace Vault role to
the secrets it needs.

## Add a cluster

Copy the [Profile example](../charts/openshell-credential-bridge/examples/kubernetes-login-profile.yaml)
and assign a unique ID. Use one external credential and one endpoint matching
the API server host and port. The credential requires `stable_placeholder: true` at launch. Set `refresh.token_url` to the login service URL and
`refresh.refresh_before` to the desired lead time.

Use Profile annotations with the prefix
`openshell.ai/credential-bridge/v1/credentials.<name>.`. The example credential
name is `kube_token`.

| Suffix | Value |
| --- | --- |
| `kind` | `kubernetes_token_refresh` |
| `api_server` | HTTPS API server authority, for example `https://api.example.com:6443` |
| `username` | LDAP account name |
| `password_ref` | Plain HCV field reference. Never put the password in a Profile. |
| `access_token_ref` | Required exact Provider value. Any non-empty string; no default, trim, or prefix. |
| `api_server_field` | Optional request field name, default `audience` |
| `token_timeout` | Optional duration from 100 ms to 30 seconds, default `5s` |
| `insecure_skip_verify` | Optional string boolean, default `"false"` |

For isolated testing, `insecure_skip_verify: "true"` disables certificate
verification for the login request only. An impersonator could then read the
password. Vault, Gateway and the sandbox's API server
connection retain their own TLS settings.

Import the Profile and create a Provider that references its ID.

```sh
openshell profile import --workspace team-a \
  -f charts/openshell-credential-bridge/examples/kubernetes-login-profile.yaml
openshell provider create --workspace team-a --name team-cluster --type k8s-team-a \
  --credential 'KUBE_TOKEN=team-a-kube-token'
openshell sandbox create --workspace team-a --provider team-cluster
```

In `KUBE_TOKEN=team-a-kube-token`, the left side is the environment key.
The right side must equal `access_token_ref` exactly. Gateway supplies the
workspace and Provider identity. The Bridge stores only the reference and
resolves the token from memory. A missing binding fails closed. Changing the
login account or `password_ref` leaves the handle intact.

Use the same exact string in `access_token_ref` and the Provider value.
See [token references](refresh.md#token-references).

For another cluster, repeat the import and Provider creation with a new Profile
ID, endpoint, API server and Provider name. Discovery follows Providers, so
importing a Profile alone triggers no login. Allow one discovery interval
(60 seconds) for a new Provider before launching a sandbox.

In a sandbox with kubectl installed and the appropriate CA trust, test a
read allowed by the cluster's RBAC and your OpenShell network policy.

```sh
kubectl --server=https://api.example.com:6443 --token="$KUBE_TOKEN" get pods -n team-a
```

## Refresh and live delivery

- Every 60 seconds the Bridge discovers Providers and rereads their Profiles.
  A changed login configuration, including `refresh_before`, replaces the
  local binding and triggers a fresh login. Removing a Provider retires its
  binding. This does not revoke an already issued token at the cluster.
- The Bridge checks the Vault password every 60 seconds,
  bypassing the request cache even for a long-lived token. A changed password
  triggers a login during that check. Unchanged data needs no additional login
  until the refresh deadline.
- At `refresh.refresh_before` (default 60 seconds before expiry) the Bridge
  reads Vault again and logs in. If the lead covers the entire lifetime, the
  next login runs halfway through the lifetime. Failed refreshes retry with
  backoff. The previous token for the same binding remains usable only until
  its original expiry. Pending delivery retries do not defer the next login.

The Bridge publishes a new generation and expiry to Gateway. Supervisor
resolves the existing handle and substitutes the new token on subsequent
inspected requests to the configured API server. The process still sees
the same `KUBE_TOKEN` placeholder. This cannot rewrite a literal token
already copied into an environment variable or an in-flight request.

The Gateway client needs `sandbox:read` for `GetSandboxProviderStatus`.
Check the Bridge logs for `kubernetes_token_refresh sandbox_delivery` with
`supervisor_applied=true` for each targeted sandbox. This confirms that the
Supervisor reported the matching revision installed. Gateway acceptance
alone does not confirm installation. The Bridge checks receipts asynchronously
for up to 30 seconds or until expiry, whichever comes first. A terminal
failure logs a warning. A timeout logs `sandbox_delivery_unconfirmed`.
See [delivery limits](refresh.md#delivery-limits).

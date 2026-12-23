# Temporary PKJWT Base64 key source

This temporary fork image supports explicit transforms on the credential annotation
`openshell.ai/credential-bridge/v1/credentials.<name>.private_key_ref`:

```yaml
openshell.ai/credential-bridge/v1/credentials.access_token.private_key_ref: "hcv:secret/data/team/key#base64(private_key)"
openshell.ai/credential-bridge/v1/credentials.access_token.access_token_ref: "hcv:secret/data/team/output#access_token"
```

Use `#base64url(private_key)` for padded or unpadded URL-safe Base64.
Standard Base64 requires padding. The whole PEM, including BEGIN/END lines and
newlines, must be encoded once. For example, in a private working directory:

```sh
umask 077
openssl base64 -A -in private-key.pem -out private-key.b64
vault kv put -mount=secret team/key private_key=@private-key.b64
rm private-key.b64
```

Keep shell tracing disabled; do not print key files or paste their contents into
command arguments, logs, or chat. Preserve appropriate permissions on the original
PEM. Base64 is an encoding, not encryption.

Plain `#private_key` continues to read unchanged PEM; there is no automatic decoding.
Only private_key_ref supports these wrappers. Keep access_token_ref untransformed
and distinct from the underlying source field. Mapping and prefix authorization
use the unwrapped Vault field; workspace identity requirements remain in force.
Reads remain fresh and decoding errors are sanitized. Signing behavior is unchanged.

Dispatch Publish on `openshell-credential-bridge-24/pkjwt-temp-base64` in the fourhu
fork. The separate manual job publishes only
`ghcr.io/fourhu/openshell-credential-bridge:temp-pkjwt-<full-commit-sha>` for
linux/amd64 and linux/arm64. Pin use to its digest from the Actions summary.
A private GHCR package requires a pull identity with read:packages; this workflow
does not change package visibility or publish stable/release/latest tags.

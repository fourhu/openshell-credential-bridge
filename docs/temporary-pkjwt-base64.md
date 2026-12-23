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

The verified image is copied by the branch-scoped manual Publish job to
`docker.io/joe4hu/openshell-credential-bridge:dev-0d80c83aa8a2`, following the existing
`dev-<12-character source SHA>` convention. The already published
`temp-pkjwt-0d80c83aa8a2fb7c6ce390e17275f4b8376095c4` tag remains available.
The shared floating `dev` tag is not moved.
It preserves index digest `sha256:040393ed78bb4ba21241e23021c68b8068ee996723800143b3e35599832213ab`,
linux/amd64 and linux/arm64 images, SBOM and provenance from the public GHCR source.
No rebuild or stable/release/latest tags are involved. The job refuses to overwrite
a destination tag with a different digest and verifies anonymous access after copy.

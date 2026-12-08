# Verifying what you downloaded

Every release image and every release archive carries a build provenance
attestation (Sigstore, signed by GitHub Actions) that ties it to this repository,
the release workflow and the commit it was built from. Each platform image also
carries a signed SPDX SBOM. This page has the commands.

Verify before you deploy, and deploy by digest rather than by tag: a tag can be
moved, a digest cannot.

## Images

```bash
gh attestation verify oci://ghcr.io/vericto/proxy:<version> --repo vericto/proxy

# Docker Hub (4.14.1 and later): the same digest, attested under its Docker Hub name
gh attestation verify oci://docker.io/vericto/vericto-proxy:<version> --repo vericto/proxy
```

The SBOM attestation (4.15.2 and later) is made for the **platform** manifest's
digest, not the multi-arch index — `docker buildx imagetools inspect` lists both:

```bash
gh attestation verify oci://ghcr.io/vericto/proxy@<platform digest> \
  --repo vericto/proxy --predicate-type https://spdx.dev/Document/v2.3
```

## Release archives

Each archive has a `.sha256` next to it (`sha256.sum` lists them all) and its own
provenance attestation:

```bash
v=<version> t=x86_64-unknown-linux-gnu
base=https://github.com/vericto/proxy/releases/download/v$v
curl -fL -O "$base/vericto-proxy-$t.tar.xz" -O "$base/vericto-proxy-$t.tar.xz.sha256"
shasum -a 256 -c "vericto-proxy-$t.tar.xz.sha256"
gh attestation verify "vericto-proxy-$t.tar.xz" --repo vericto/proxy
```

On Windows, check the `.zip` with `Get-FileHash -Algorithm SHA256` against its
`.sha256` file, or use `gh attestation verify` the same way.

## Up to and including 5.2.0: verify offline

For those releases `gh attestation verify --repo` returns `HTTP 404`. The
attestations exist and the signatures are valid; what changed is where GitHub
indexes them. They were signed while this repository belonged to a personal
account named `vericto`, since renamed `vericto-admin`, and GitHub indexes an
attestation under the account that signed it — so `--repo` and `--owner` no
longer find them.

Fetch the bundle from that account and verify it against the repository path the
signing certificate records, which is the name from before the move:

```bash
digest=sha256:...   # index digest for provenance, from `docker buildx imagetools inspect`
gh api "users/vericto-admin/attestations/$digest" --jq '.attestations[].bundle' > bundle.jsonl
gh attestation verify "oci://ghcr.io/vericto/vericto-proxy@$digest" \
  --bundle bundle.jsonl --repo vericto/vericto-proxy
```

The same two commands verify the SBOM (platform digest, plus
`--predicate-type https://spdx.dev/Document/v2.3`) and the release binaries (the
file path in place of the `oci://` reference).

## What ships inside

The image carries `LICENSE`, `NOTICE`, `THIRD_PARTY_LICENSES` (the licenses of
the dependencies compiled into the binary) and `RUNTIME_BASE_LICENSES` (the
pinned base-image packages) in `/usr/share/doc/vericto-proxy/`, with package
SPDX documents under `/var/lib/db/sbom`. Each release archive (5.0.1 and later)
carries `LICENSE`, `NOTICE` and `THIRD_PARTY_LICENSES` next to the binary.

The image has no shell and no `cat`, so read its copy by copying the file out:

```bash
id=$(docker create ghcr.io/vericto/proxy:latest)
docker cp "$id":/usr/share/doc/vericto-proxy/THIRD_PARTY_LICENSES - | tar -xO
docker rm "$id" >/dev/null
```

# Releases

A release is made by pushing a signed version tag from the default branch:

```sh
git tag -s v1.2.3 -m "1.2.3"
git push origin v1.2.3
```

| Tag | Release |
| --- | --- |
| `v1.2.3` | Stable |
| `v1.2.3-1` | Stable: a new packaging of the same version |
| `v1.2.3-rc1` | Prerelease |

A stable release becomes the repository's latest one unless a newer version is
already out, so `v1.2.4` can follow `v2.0.0`.

## Verifying a download

The signatures need OpenSSL 3.5 or newer and the public keys from `keys/` in
the repository. With those, the downloaded files, `SHA256SUMS` and the three
`.sig` files in one directory:

```sh
openssl pkeyutl -verify -pubin -inkey release-mldsa87.pub -rawin \
    -in SHA256SUMS -sigfile SHA256SUMS.mldsa87.sig
openssl pkeyutl -verify -pubin -inkey release-slhdsa256s.pub -rawin \
    -in SHA256SUMS -sigfile SHA256SUMS.slhdsa256s.sig
openssl pkeyutl -verify -pubin -inkey release-ed448.pub -rawin \
    -in SHA256SUMS -sigfile SHA256SUMS.ed448.sig
sha256sum --ignore-missing -c SHA256SUMS
```

The three algorithms rest on different mathematics: ML-DSA-87 on lattices,
SLH-DSA-SHA2-256s only on the SHA-2 hash functions, and Ed448 on an elliptic
curve. The first two are post-quantum. A release should pass all three; if one
algorithm is ever broken, the others still hold.

The attestation shows which workflow, commit and tag a file was built from.
It needs the [GitHub CLI](https://cli.github.com/):

```sh
gh attestation verify FILE --repo nosini/eap-enroll-server \
    --signer-workflow nosini/eap-enroll-server/.github/workflows/sign.yml \
    --source-ref refs/tags/v1.2.3 --deny-self-hosted-runners
```

Signatures and attestation answer different questions. The signatures prove
possession of the project's own keys and don't depend on GitHub. The
attestation is signed through Sigstore, whose short-lived keys are ECDSA P-256. It isn't
post-quantum, and neither GitHub nor Sigstore offers a choice of algorithm
here, so the project's own signatures are the ones that hold up in the long
term.

## How it works

`.github/workflows/release.yml` runs these in order and stops at the first
failure:

1. **Check the tag**: it has to be a version, be reachable from the default
   branch, and have all three public keys in `keys/`.
2. **Checks** (`checks.yml`): `gofmt`, `go vet`, the tests with the race
   detector and linters for the workflows, on runners of their own. They also
   run on pushes to `main` and on pull requests.
3. **Build** (`build.yml`): builds the binary and passes on its SHA-256
   checksum. It has read access to the repository and no secrets. It can also
   be started by hand, without signing or publishing.
4. **Sign** (`sign.yml`): two jobs that work on the checksums alone and never
   download the files. The first signs `SHA256SUMS` with all three keys and
   checks the result against `keys/`; the second then creates the attestation.
   Only the first can read the keys, and only the second can request an OIDC
   token.
5. **Publish**: checks the signatures and every file again, then creates the
   release. It is the only job that can write to the repository.

If a run fails while publishing, re-running it finishes the draft it left
behind, unless that draft has files that aren't part of the release. The files
of a published release are never replaced; a fix needs a new version.

## Reproducing a build

The same commit, Go release and flags give the same binary on any machine.
The Go release is pinned in `.github/actions/install-go/action.yml`. With
that release first on `PATH`:

```sh
git checkout v1.2.3
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOTOOLCHAIN=local GOFLAGS='' \
    go build -trimpath -buildvcs=false -o eap-enroll ./cmd/eap-enroll
sha256sum eap-enroll
```

## Updating the pins

Dependabot proposes new versions of the pinned actions every week. The Go
release (version and SHA-256 from <https://go.dev/dl/>), the runner image and
`actionlint` in `checks.yml` are updated by hand.

## Setting up the repository

### Release keys

The keys are made on a trusted computer, outside any checkout, with OpenSSL
3.5 or newer. They are used for this project only.

```sh
umask 077
mkdir release-keys
cd release-keys
openssl genpkey -algorithm ML-DSA-87 -out release-mldsa87.key
openssl genpkey -algorithm SLH-DSA-SHA2-256s -out release-slhdsa256s.key
openssl genpkey -algorithm ED448 -out release-ed448.key
openssl pkey -in release-mldsa87.key -pubout -out release-mldsa87.pub
openssl pkey -in release-slhdsa256s.key -pubout -out release-slhdsa256s.pub
openssl pkey -in release-ed448.key -pubout -out release-ed448.pub
```

The three `.pub` files go into the repository's `keys/` directory. The private
keys need a backup outside GitHub, which never shows a secret again.

### Release environment

The private keys are secrets of an environment that only `v*` tags can use.
Repository secrets would work too, but any workflow on any branch could read
them.

```sh
repo=nosini/eap-enroll-server
gh api -X PUT "repos/$repo/environments/release" \
    -F 'deployment_branch_policy[protected_branches]=false' \
    -F 'deployment_branch_policy[custom_branch_policies]=true'
gh api -X POST "repos/$repo/environments/release/deployment-branch-policies" \
    -f name='v*' -f type=tag
gh secret set RELEASE_SIGNING_KEY_MLDSA87 --repo "$repo" --env release < release-mldsa87.key
gh secret set RELEASE_SIGNING_KEY_SLHDSA256S --repo "$repo" --env release < release-slhdsa256s.key
gh secret set RELEASE_SIGNING_KEY_ED448 --repo "$repo" --env release < release-ed448.key
```

### Repository settings

- **Settings → General → Releases → Enable release immutability**: GitHub
  then locks the files and tag of every published release and attests the
  release itself, which `gh release verify v1.2.3` checks.
- **Settings → Rules → Rulesets**: a tag ruleset for `v*` that limits who can
  create, move and delete release tags. Whoever can push such a tag can make
  a signed release.

## Replacing the release keys

Make a new set, replace the files in `keys/` and the three secrets, and tag the
next release from that commit. Older releases still verify with the keys at
their own tag. If a private key has leaked, say so in the release notes:
anything signed with it can no longer be trusted on the signature alone.

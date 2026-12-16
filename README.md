# Terraform Provider: TLS

The TLS provider provides utilities for working with *Transport Layer Security*
keys and certificates. It provides resources that
allow private keys, certificates and certificate requests to be
created as part of a Terraform deployment.

## Documentation, questions and discussions

Official documentation on how to use this provider can be found on the 
[Terraform Registry](https://registry.terraform.io/providers/hashicorp/tls/latest/docs).
In case of specific questions or discussions, please use the
HashiCorp [Terraform Providers Discuss forums](https://discuss.hashicorp.com/c/terraform-providers/31),
in accordance with HashiCorp [Community Guidelines](https://www.hashicorp.com/community-guidelines).

We also provide:

* [Support](.github/SUPPORT.md) page for help when using the provider
* [Contributing](.github/CONTRIBUTING.md) guidelines in case you want to help this project
* [Design](DESIGN.md) documentation to understand the scope and maintenance decisions

The remainder of this document will focus on the development aspects of the provider.

## Compatibility

Compatibility table between this provider, the [Terraform Plugin Protocol](https://www.terraform.io/plugin/how-terraform-works#terraform-plugin-protocol)
version it implements, and Terraform:

| TLS Provider | Terraform Plugin Protocol | Terraform |
|:------------:|:-------------------------:|:---------:|
|   `>= 4.x`   |            `5`            | `>= 0.12` |
|   `>= 3.x`   |            `5`            | `>= 0.12` |
|   `>= 2.x`   |        `4` and `5`        | `<= 0.12` |
|   `>= 0.x`   |            `4`            | `<= 0.11` |

Details can be found querying the [Registry API](https://www.terraform.io/internals/provider-registry-protocol#list-available-versions)
that return all the details about which version are currently available for a particular provider.
[Here](https://registry.terraform.io/v1/providers/hashicorp/tls/versions) are the details for TLS (JSON response).

## Requirements

* [Terraform](https://www.terraform.io/downloads)
* [Go](https://go.dev/doc/install) (1.27.4 or later)
* [GNU Make](https://www.gnu.org/software/make/)
* [golangci-lint](https://golangci-lint.run/usage/install/#local-installation) (optional)

## Development

### Building

1. `git clone` this repository and `cd` into its directory
2. `make` will trigger the Golang build

The provided `GNUmakefile` defines additional commands generally useful during development,
like for running tests, generating documentation, code formatting and linting.
Taking a look at it's content is recommended.

### Testing

In order to test the provider, you can run

* `make test` to run provider tests
* `make testacc` to run provider acceptance tests

It's important to note that acceptance tests (`testacc`) will actually spawn
`terraform` and the provider. Read more about they work on the
[official page](https://www.terraform.io/plugin/sdkv2/testing/acceptance-tests).

### Generating documentation

This provider uses [terraform-plugin-docs](https://github.com/hashicorp/terraform-plugin-docs/)
to generate documentation and store it in the `docs/` directory.
Once a release is cut, the Terraform Registry will download the documentation from `docs/`
and associate it with the release version. Read more about how this works on the
[official page](https://www.terraform.io/registry/providers/docs).

Use `make generate` to ensure the documentation is regenerated with any changes.

### Using a development build

If [running tests and acceptance tests](#testing) isn't enough, it's possible to set up a local terraform configuration
to use a development builds of the provider. This can be achieved by leveraging the Terraform CLI
[configuration file development overrides](https://www.terraform.io/cli/config/config-file#development-overrides-for-provider-developers).

First, use `make install` to place a fresh development build of the provider in your
[`${GOBIN}`](https://pkg.go.dev/cmd/go#hdr-Compile_and_install_packages_and_dependencies)
(defaults to `${GOPATH}/bin` or `${HOME}/go/bin` if `${GOPATH}` is not set). Repeat
this every time you make changes to the provider locally.

Then, setup your environment following [these instructions](https://www.terraform.io/plugin/debugging#terraform-cli-development-overrides)
to make your local terraform use your local build.

### Testing GitHub Actions

This project uses [GitHub Actions](https://docs.github.com/en/actions/automating-builds-and-tests) to realize its CI.

Sometimes it might be helpful to locally reproduce the behaviour of those actions,
and for this we use [act](https://github.com/nektos/act). Once installed, you can _simulate_ the actions executed
when opening a PR with:

```shell
# List of workflows for the 'pull_request' action
$ act -l pull_request

# Execute the workflows associated with the `pull_request' action 
$ act pull_request
```

## Releasing

The releasable builds are generated from the [build GH workflow](./.github/workflows/build.yml) and the release/promotion process
is completed via internal HashiCorp deployment tooling. Prior to release, the changelog should be updated in `main` with
the changie tool, example:

```sh
changie batch 4.1.0 && changie merge
```

## License

[Mozilla Public License v2.0](./LICENSE)

## Post-quantum certificates

Use `algorithm = "MLDSA44"` in `tls_private_key` to generate an ML-DSA-44 signing key.
`MLDSA65` and `MLDSA87` are also supported. ML-DSA-44 is recommended for most applications
by the [Go standard library](https://pkg.go.dev/crypto/mldsa).
The managed and ephemeral private-key resources produce PKCS#8 PEM keys and PKIX PEM public keys.
OpenSSH keys and SSH fingerprints are empty for ML-DSA.
Imported ML-DSA private keys must use the seed-only PKCS#8 representation supported by Go.
Go rejects expanded-key and combined seed/expanded-key encodings.
When converting an OpenSSL key, select `-provparam ml-dsa.output_formats=seed-only`.
ML-DSA certificate key usages are limited to `digital_signature`, `content_commitment`,
`cert_signing`, and `crl_signing`, plus appropriate extended usages such as `server_auth`.

ML-DSA keys work with `tls_self_signed_cert`, `tls_cert_request`, `tls_locally_signed_cert`,
and `tls_public_key`. For a fully ML-DSA certificate chain, use ML-DSA keys for both the CA
and the leaf. Certificate consumers must support ML-DSA X.509 signatures.
ML-KEM is a key encapsulation algorithm for key exchange, not a certificate signing algorithm.
Generating these certificates does not configure a server's TLS key exchange or public trust.
See [Cloudflare's explanation of ML-DSA signatures](https://blog.cloudflare.com/ml-dsa-will-have-to-do/).

Building the provider requires Go 1.27.4 or later for standard-library ML-DSA and X.509 support, including the subsequent security fixes.

```hcl
resource "tls_private_key" "pqc" {
  algorithm = "MLDSA44"
}

resource "tls_self_signed_cert" "pqc" {
  private_key_pem       = tls_private_key.pqc.private_key_pem
  validity_period_hours = 24
  allowed_uses          = ["digital_signature", "server_auth"]
  dns_names             = ["example.test"]

  subject {
    common_name = "example.test"
  }
}
```

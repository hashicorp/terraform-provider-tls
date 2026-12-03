// Copyright IBM Corp. 2017, 2026
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"crypto/mldsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"testing"

	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-testing/echoprovider"
	r "github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/tfversion"
)

func TestMLDSACertificates(t *testing.T) {
	for _, algorithm := range []Algorithm{MLDSA44, MLDSA65, MLDSA87} {
		t.Run(algorithm.String(), func(t *testing.T) {
			var ca *x509.Certificate
			r.UnitTest(t, r.TestCase{
				ProtoV5ProviderFactories: protoV5ProviderFactories(),
				Steps: []r.TestStep{{
					Config: fmt.Sprintf(`
resource "tls_private_key" "ca" { algorithm = %[1]q }
resource "tls_private_key" "leaf" { algorithm = %[1]q }
data "tls_public_key" "test" { private_key_pem = tls_private_key.leaf.private_key_pem }
resource "tls_self_signed_cert" "ca" {
 private_key_pem = tls_private_key.ca.private_key_pem
 is_ca_certificate = true
 validity_period_hours = 24
 allowed_uses = ["cert_signing", "crl_signing", "digital_signature"]
 subject { common_name = "ML-DSA test CA" }
}
resource "tls_cert_request" "leaf" {
 private_key_pem = tls_private_key.leaf.private_key_pem
 dns_names = ["example.test"]
 subject { common_name = "example.test" }
}
resource "tls_locally_signed_cert" "leaf" {
 cert_request_pem = tls_cert_request.leaf.cert_request_pem
 ca_private_key_pem = tls_private_key.ca.private_key_pem
 ca_cert_pem = tls_self_signed_cert.ca.cert_pem
 validity_period_hours = 1
 allowed_uses = ["digital_signature", "server_auth"]
}
`, algorithm),
					Check: r.ComposeAggregateTestCheckFunc(
						r.TestCheckResourceAttr("tls_self_signed_cert.ca", "key_algorithm", algorithm.String()),
						r.TestCheckResourceAttr("tls_locally_signed_cert.leaf", "ca_key_algorithm", algorithm.String()),
						r.TestCheckResourceAttr("data.tls_public_key.test", "algorithm", algorithm.String()),
						r.TestCheckResourceAttr("tls_private_key.ca", "private_key_openssh", ""),
						r.TestCheckResourceAttr("tls_private_key.ca", "public_key_openssh", ""),
						r.TestCheckResourceAttr("tls_private_key.ca", "public_key_fingerprint_sha256", ""),
						r.TestCheckResourceAttrWith("tls_private_key.ca", "private_key_pem", func(value string) error {
							key, actual, err := parsePrivateKeyPEM([]byte(value))
							if err != nil {
								return err
							}
							if actual != algorithm {
								return fmt.Errorf("got algorithm %s", actual)
							}
							if prvKeySupportsOpenSSHMarshalling(key) {
								return fmt.Errorf("ML-DSA must not use OpenSSH encoding")
							}
							return nil
						}),
						r.TestCheckResourceAttrWith("tls_self_signed_cert.ca", "cert_pem", func(value string) error {
							block, _ := pem.Decode([]byte(value))
							if block == nil {
								return fmt.Errorf("missing CA PEM")
							}
							var err error
							ca, err = x509.ParseCertificate(block.Bytes)
							if err != nil {
								return err
							}
							if _, ok := ca.PublicKey.(*mldsa.PublicKey); !ok {
								return fmt.Errorf("unexpected public key %T", ca.PublicKey)
							}
							if len(ca.SubjectKeyId) != 20 {
								return fmt.Errorf("missing subject key ID")
							}
							return ca.CheckSignatureFrom(ca)
						}),
						r.TestCheckResourceAttrWith("tls_cert_request.leaf", "cert_request_pem", func(value string) error {
							block, _ := pem.Decode([]byte(value))
							if block == nil {
								return fmt.Errorf("missing CSR PEM")
							}
							csr, err := x509.ParseCertificateRequest(block.Bytes)
							if err != nil {
								return err
							}
							return csr.CheckSignature()
						}),
						r.TestCheckResourceAttrWith("tls_locally_signed_cert.leaf", "cert_pem", func(value string) error {
							block, _ := pem.Decode([]byte(value))
							if block == nil {
								return fmt.Errorf("missing leaf PEM")
							}
							cert, err := x509.ParseCertificate(block.Bytes)
							if err != nil {
								return err
							}
							if ca == nil {
								return fmt.Errorf("CA not parsed")
							}
							roots := x509.NewCertPool()
							roots.AddCert(ca)
							_, err = cert.Verify(x509.VerifyOptions{Roots: roots, DNSName: "example.test"})
							return err
						}),
					),
				}},
			})
		})
	}
}

func TestMLDSAEphemeralPrivateKey(t *testing.T) {
	for _, algorithm := range []Algorithm{MLDSA44, MLDSA65, MLDSA87} {
		t.Run(algorithm.String(), func(t *testing.T) {
			r.UnitTest(t, r.TestCase{
				TerraformVersionChecks:   []tfversion.TerraformVersionCheck{tfversion.SkipBelow(tfversion.Version1_10_0)},
				ProtoV5ProviderFactories: protoV5ProviderFactories(),
				ProtoV6ProviderFactories: map[string]func() (tfprotov6.ProviderServer, error){"echo": echoprovider.NewProviderServer()},
				Steps: []r.TestStep{{
					Config: ephemeralPrivateKeyWithEchoConfig(fmt.Sprintf(`ephemeral "tls_private_key" "test" { algorithm = %q }`, algorithm)),
					Check: r.ComposeAggregateTestCheckFunc(
						r.TestCheckResourceAttr("echo.tls_private_key_test", "data.private_key_openssh", ""),
						r.TestCheckResourceAttr("echo.tls_private_key_test", "data.public_key_openssh", ""),
						r.TestCheckResourceAttrWith("echo.tls_private_key_test", "data.private_key_pem_pkcs8", func(value string) error {
							_, actual, err := parsePrivateKeyPEM([]byte(value))
							if err != nil {
								return err
							}
							if actual != algorithm {
								return fmt.Errorf("got algorithm %s", actual)
							}
							return nil
						}),
					),
				}},
			})
		})
	}
}

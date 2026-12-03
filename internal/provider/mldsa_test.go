// Copyright IBM Corp. 2017, 2026
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-testing/echoprovider"
	r "github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/tfversion"
)

func TestMLDSACertificates(t *testing.T) {
	for _, tc := range []struct{ ca, leaf Algorithm }{
		{MLDSA44, MLDSA44}, {MLDSA65, MLDSA65}, {MLDSA87, MLDSA87},
		{MLDSA44, ED25519}, {MLDSA65, ECDSA}, {MLDSA87, RSA},
	} {
		algorithm := tc.ca
		t.Run(algorithm.String()+"_"+tc.leaf.String(), func(t *testing.T) {
			var keyPEM, csrPEM string
			var ca *x509.Certificate
			r.UnitTest(t, r.TestCase{
				ProtoV5ProviderFactories: protoV5ProviderFactories(),
				Steps: []r.TestStep{{
					Config: fmt.Sprintf(`
resource "tls_private_key" "ca" { algorithm = %[1]q }
resource "tls_private_key" "leaf" { algorithm = %[2]q }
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
`, algorithm, tc.leaf),
					Check: r.ComposeAggregateTestCheckFunc(
						r.TestCheckResourceAttr("tls_self_signed_cert.ca", "key_algorithm", algorithm.String()),
						r.TestCheckResourceAttr("tls_locally_signed_cert.leaf", "ca_key_algorithm", algorithm.String()),
						r.TestCheckResourceAttr("data.tls_public_key.test", "algorithm", tc.leaf.String()),
						r.TestCheckResourceAttr("tls_private_key.ca", "private_key_openssh", ""),
						r.TestCheckResourceAttr("tls_private_key.ca", "public_key_openssh", ""),
						r.TestCheckResourceAttr("tls_private_key.ca", "public_key_fingerprint_sha256", ""),
						r.TestCheckResourceAttrWith("tls_private_key.ca", "private_key_pem", func(value string) error {
							keyPEM = value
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
							var spki struct {
								Algorithm asn1.RawValue
								PublicKey asn1.BitString
							}
							if _, err := asn1.Unmarshal(ca.RawSubjectPublicKeyInfo, &spki); err != nil {
								return err
							}
							expectedID := sha1.Sum(spki.PublicKey.Bytes)
							if !bytes.Equal(ca.SubjectKeyId, expectedID[:]) {
								return fmt.Errorf("incorrect subject key ID")
							}
							expectedSignature := map[Algorithm]x509.SignatureAlgorithm{MLDSA44: x509.MLDSA44, MLDSA65: x509.MLDSA65, MLDSA87: x509.MLDSA87}[algorithm]
							if ca.SignatureAlgorithm != expectedSignature {
								return fmt.Errorf("unexpected signature algorithm %s", ca.SignatureAlgorithm)
							}
							return ca.CheckSignatureFrom(ca)
						}),
						r.TestCheckResourceAttrWith("tls_cert_request.leaf", "cert_request_pem", func(value string) error {
							block, _ := pem.Decode([]byte(value))
							if block == nil {
								return fmt.Errorf("missing CSR PEM")
							}
							csrPEM = value
							csr, err := parseCertificateRequest([]byte(value))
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
							if err != nil {
								return err
							}
							if _, err := cert.Verify(x509.VerifyOptions{Roots: roots, DNSName: "wrong.test"}); err == nil {
								return fmt.Errorf("accepted incorrect hostname")
							}
							if !bytes.Equal(cert.AuthorityKeyId, ca.SubjectKeyId) {
								return fmt.Errorf("incorrect authority key ID")
							}
							testMLDSAOpenSSL(t, ca.Raw, cert.Raw, keyPEM, csrPEM)
							cert.Signature[0] ^= 1
							if err := cert.CheckSignatureFrom(ca); err == nil {
								return fmt.Errorf("accepted tampered certificate signature")
							}
							return nil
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

// Set TLS_TEST_OPENSSL to an OpenSSL 3.5+ executable to independently verify provider output.
func testMLDSAOpenSSL(t *testing.T, ca, leaf []byte, key, csr string) {
	t.Helper()
	binary := os.Getenv("TLS_TEST_OPENSSL")
	if binary == "" {
		return
	}
	dir := t.TempDir()
	files := map[string][]byte{
		"ca.pem":   pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca}),
		"leaf.pem": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf}),
		"key.pem":  []byte(key), "csr.pem": []byte(csr),
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, args := range [][]string{
		{"pkey", "-in", "key.pem", "-check", "-noout"},
		{"req", "-in", "csr.pem", "-verify", "-noout"},
		{"verify", "-check_ss_sig", "-CAfile", "ca.pem", "ca.pem"},
		{"verify", "-CAfile", "ca.pem", "-verify_hostname", "example.test", "leaf.pem"},
	} {
		cmd := exec.Command(binary, args...)
		cmd.Dir = dir
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("OpenSSL %v: %v: %s", args, err, output)
		}
	}
}

func TestMLDSARejectsEncryptionKeyUsage(t *testing.T) {
	for _, usage := range []string{"key_encipherment", "data_encipherment", "key_agreement", "encipher_only", "decipher_only"} {
		t.Run(usage, func(t *testing.T) {
			r.UnitTest(t, r.TestCase{
				ProtoV5ProviderFactories: protoV5ProviderFactories(),
				Steps: []r.TestStep{{
					Config: fmt.Sprintf(`
resource "tls_private_key" "test" { algorithm = "MLDSA44" }
resource "tls_self_signed_cert" "test" {
 private_key_pem = tls_private_key.test.private_key_pem
 validity_period_hours = 1
 allowed_uses = ["digital_signature",%q]
}
`, usage),
					ExpectError: regexp.MustCompile("Invalid ML-DSA key usage"),
				}},
			})
		})
	}
}

func TestCertificateRequestRejectsTamperedSignatures(t *testing.T) {
	for _, algorithm := range []Algorithm{RSA, ECDSA, ED25519, MLDSA44, MLDSA65, MLDSA87} {
		t.Run(algorithm.String(), func(t *testing.T) {
			conf := privateKeyResourceModel{RSABits: types.Int64Value(2048), ECDSACurve: types.StringValue("P256")}
			key, err := keyGenerators[algorithm](&conf)
			if err != nil {
				t.Fatal(err)
			}
			der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
			if err != nil {
				t.Fatal(err)
			}
			valid := pem.EncodeToMemory(&pem.Block{Type: PreambleCertificateRequest.String(), Bytes: der})
			if _, err := parseCertificateRequest(valid); err != nil {
				t.Fatal(err)
			}
			der[len(der)-1] ^= 1
			tampered := pem.EncodeToMemory(&pem.Block{Type: PreambleCertificateRequest.String(), Bytes: der})
			if _, err := parseCertificateRequest(tampered); err == nil {
				t.Fatal("accepted tampered CSR signature")
			}
		})
	}
}

func TestMLDSAIntermediateCAAndTLS(t *testing.T) {
	for _, rootAlgorithm := range []Algorithm{MLDSA44, RSA} {
		t.Run(rootAlgorithm.String(), func(t *testing.T) {
			var rootPEM, intermediatePEM, leafKeyPEM string
			r.UnitTest(t, r.TestCase{
				ProtoV5ProviderFactories: protoV5ProviderFactories(),
				Steps: []r.TestStep{{
					Config: fmt.Sprintf(`
resource "tls_private_key" "root" { algorithm = %q }
resource "tls_private_key" "intermediate" { algorithm = "MLDSA65" }
resource "tls_private_key" "leaf" { algorithm = "MLDSA87" }
resource "tls_self_signed_cert" "root" {
 private_key_pem = tls_private_key.root.private_key_pem
 is_ca_certificate = true
 max_path_length = 1
 validity_period_hours = 24
 allowed_uses = ["cert_signing", "crl_signing"]
 subject { common_name = "Root CA" }
}
resource "tls_cert_request" "intermediate" {
 private_key_pem = tls_private_key.intermediate.private_key_pem
 subject { common_name = "Intermediate CA" }
}
resource "tls_locally_signed_cert" "intermediate" {
 cert_request_pem = tls_cert_request.intermediate.cert_request_pem
 ca_private_key_pem = tls_private_key.root.private_key_pem
 ca_cert_pem = tls_self_signed_cert.root.cert_pem
 is_ca_certificate = true
 validity_period_hours = 12
 allowed_uses = ["cert_signing", "crl_signing"]
}
resource "tls_cert_request" "leaf" {
 private_key_pem = tls_private_key.leaf.private_key_pem
 dns_names = ["example.test"]
 subject { common_name = "example.test" }
}
resource "tls_locally_signed_cert" "leaf" {
 cert_request_pem = tls_cert_request.leaf.cert_request_pem
 ca_private_key_pem = tls_private_key.intermediate.private_key_pem
 ca_cert_pem = tls_locally_signed_cert.intermediate.cert_pem
 validity_period_hours = 1
 allowed_uses = ["digital_signature", "server_auth"]
}
`, rootAlgorithm),
					Check: r.ComposeAggregateTestCheckFunc(
						r.TestCheckResourceAttrWith("tls_self_signed_cert.root", "cert_pem", func(value string) error {
							rootPEM = value
							return nil
						}),
						r.TestCheckResourceAttrWith("tls_locally_signed_cert.intermediate", "cert_pem", func(value string) error {
							intermediatePEM = value
							return nil
						}),
						r.TestCheckResourceAttrWith("tls_private_key.leaf", "private_key_pem", func(value string) error {
							leafKeyPEM = value
							return nil
						}),
						r.TestCheckResourceAttrWith("tls_locally_signed_cert.leaf", "cert_pem", func(value string) error {
							root, err := parseCertificate([]byte(rootPEM))
							if err != nil {
								return err
							}
							intermediate, err := parseCertificate([]byte(intermediatePEM))
							if err != nil {
								return err
							}
							leaf, err := parseCertificate([]byte(value))
							if err != nil {
								return err
							}
							if !bytes.Equal(intermediate.AuthorityKeyId, root.SubjectKeyId) || !bytes.Equal(leaf.AuthorityKeyId, intermediate.SubjectKeyId) {
								return fmt.Errorf("incorrect intermediate/leaf key identifiers")
							}
							if err := leaf.CheckSignatureFrom(root); err == nil {
								return fmt.Errorf("leaf signature accepted with incorrect issuing CA")
							}
							pair, err := tls.X509KeyPair([]byte(value+intermediatePEM), []byte(leafKeyPEM))
							if err != nil {
								return err
							}
							roots := x509.NewCertPool()
							roots.AddCert(root)
							server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
								w.WriteHeader(http.StatusNoContent)
							}))
							server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}}
							server.StartTLS()
							defer server.Close()
							transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "example.test", MinVersion: tls.VersionTLS13}}
							defer transport.CloseIdleConnections()
							client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
							response, err := client.Get(server.URL)
							if err != nil {
								return err
							}
							if err := response.Body.Close(); err != nil {
								return err
							}
							if response.StatusCode != http.StatusNoContent || response.TLS == nil || response.TLS.Version != tls.VersionTLS13 {
								return fmt.Errorf("expected successful TLS 1.3 request")
							}
							if len(response.TLS.VerifiedChains) != 1 || len(response.TLS.VerifiedChains[0]) != 3 {
								return fmt.Errorf("expected verified root/intermediate/leaf chain")
							}
							return nil
						}),
					),
				}},
			})
		})
	}
}

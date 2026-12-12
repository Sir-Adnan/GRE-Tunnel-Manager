package control

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"math/big"
	"regexp"
	"strings"
	"time"
)

// Rathole TLS and WSS verify the entrance certificate on the destination.
// A paired setup makes one self-signed certificate per tunnel, named after
// the tunnel rather than an address so that moving an IP keeps it valid. The
// certificate travels as base64 DER in Reverse.Certificate on both ends; the
// entrance also gets its PKCS #8 key in Reverse.Key.
var derBase64Pattern = regexp.MustCompile(`^[A-Za-z0-9+/]+={0,2}$`)

func derBase64(s string) bool {
	return len(s) >= 40 && len(s) <= 3000 && derBase64Pattern.MatchString(s)
}

// RatholeHostname is the name the certificate is issued for and the
// destination verifies (src/rathole.sh derives the same one).
func RatholeHostname(name string) string {
	return strings.ReplaceAll(strings.ToLower(name), "_", "-")
}

// NewRatholeCertificate returns a certificate and key for tunnel name.
func NewRatholeCertificate(name string, now time.Time) (certificate, key string, err error) {
	private, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return "", "", e
	}
	serial, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if e != nil {
		return "", "", e
	}
	host := RatholeHostname(name)
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: host},
		DNSNames:              []string{host},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, e := x509.CreateCertificate(rand.Reader, template, template, &private.PublicKey, private)
	if e != nil {
		return "", "", e
	}
	pkcs8, e := x509.MarshalPKCS8PrivateKey(private)
	if e != nil {
		return "", "", e
	}
	return base64.StdEncoding.EncodeToString(der), base64.StdEncoding.EncodeToString(pkcs8), nil
}

// ratholeTLS checks the certificate material of a TLS or WSS end: a
// certificate for the tunnel's name on both, and its key on the entrance only.
func ratholeTLS(r Reverse) error {
	bad := errors.New("rathole TLS needs the tunnel certificate; create it as a paired tunnel")
	if !derBase64(r.Certificate) {
		return bad
	}
	der, e := base64.StdEncoding.DecodeString(r.Certificate)
	if e != nil {
		return bad
	}
	cert, e := x509.ParseCertificate(der)
	if e != nil || cert.VerifyHostname(RatholeHostname(r.Name)) != nil {
		return bad
	}
	if r.Role != "entrance" {
		if r.Key != "" {
			return bad
		}
		return nil
	}
	if !derBase64(r.Key) {
		return bad
	}
	raw, e := base64.StdEncoding.DecodeString(r.Key)
	if e != nil {
		return bad
	}
	key, e := x509.ParsePKCS8PrivateKey(raw)
	signer, ok := key.(crypto.Signer)
	if e != nil || !ok {
		return bad
	}
	public, ok := signer.Public().(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !public.Equal(cert.PublicKey) {
		return bad
	}
	return nil
}

// pemBase64 turns a PEM file's first block of the given type into base64 DER
// (backups read the certificate files back this way).
func pemBase64(raw, kind string) (string, error) {
	block, _ := pem.Decode([]byte(raw))
	if block == nil || block.Type != kind {
		return "", errors.New("invalid " + strings.ToLower(kind) + " file")
	}
	return base64.StdEncoding.EncodeToString(block.Bytes), nil
}

// ratholeTLSFiles reads a TLS rathole end's certificate (and, on the
// entrance, its key) back for a backup; restore writes the same ones, so the
// other end keeps trusting this one.
func (m *Manager) ratholeTLSFiles(id string, r *Reverse) error {
	raw, e := boundedConfig(m.ConfigDir, id+".crt")
	if e != nil {
		return e
	}
	if r.Certificate, e = pemBase64(raw, "CERTIFICATE"); e != nil {
		return e
	}
	r.Key = ""
	if r.Role == "entrance" {
		if raw, e = boundedConfig(m.ConfigDir, id+".key"); e != nil {
			return e
		}
		if r.Key, e = pemBase64(raw, "PRIVATE KEY"); e != nil {
			return e
		}
	}
	return ratholeTLS(*r)
}

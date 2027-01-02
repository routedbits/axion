package certs

import (
	"bytes"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strings"
)

const (
	pemCertificate = "CERTIFICATE"
	pemKey         = "PRIVATE KEY"
)

// ParseChain reads certificates in PEM format and returns them without anything
// else that was in the text.
func ParseChain(text string) (string, error) {
	chain, _, err := split(text)
	if err != nil {
		return "", err
	}
	if len(chain) == 0 {
		return "", errors.New("there is no certificate in PEM format, which starts with -----BEGIN CERTIFICATE-----")
	}
	return encodeChain(chain), nil
}

// ParseKey reads a private key in one of the usual formats and returns it as
// PKCS #8.
func ParseKey(text string) (string, error) {
	_, key, err := split(text)
	if err != nil {
		return "", err
	}
	if key == nil {
		return "", errors.New("there is no private key in PEM format, which starts with -----BEGIN PRIVATE KEY-----")
	}
	return encodeKey(key)
}

// Split takes what a certificate authority delivers, in any order, and returns
// the chain, beginning with the certificate for the key, and the key.
func Split(text string) (chain, key string, err error) {
	certs, k, err := split(text)
	if err != nil {
		return "", "", err
	}
	if k == nil || len(certs) == 0 {
		return "", "", errors.New("both the certificate and its private key are needed, in PEM format")
	}
	i := slices.IndexFunc(certs, func(c *x509.Certificate) bool { return belongs(c, k) })
	if i < 0 {
		return "", "", errors.New("the private key does not belong to any of the certificates")
	}
	ordered := []*x509.Certificate{certs[i]}
	for certs = slices.Delete(certs, i, i+1); ; {
		last := ordered[len(ordered)-1]
		i := slices.IndexFunc(certs, func(c *x509.Certificate) bool { return last.CheckSignatureFrom(c) == nil })
		if i < 0 {
			break // what is left has nothing to do with it
		}
		ordered = append(ordered, certs[i])
		certs = slices.Delete(certs, i, i+1)
	}
	key, err = encodeKey(k)
	return encodeChain(ordered), key, err
}

// Pair combines a chain with its key.
func Pair(chain, key string) (*tls.Certificate, error) {
	certs, _, err := split(chain)
	if err != nil {
		return nil, err
	}
	_, k, err := split(key)
	if err != nil {
		return nil, err
	}
	switch {
	case len(certs) == 0 || k == nil:
		return nil, errors.New("both chain and private-key are needed")
	case !belongs(certs[0], k):
		return nil, errors.New("private-key does not belong to the first certificate of the chain")
	}
	out := &tls.Certificate{PrivateKey: k, Leaf: certs[0]}
	for _, c := range certs {
		out.Certificate = append(out.Certificate, c.Raw)
	}
	return out, nil
}

// ForServer checks that clients could accept a certificate for a service of this router.
// Those by which the router is a client itself need no names.
func ForServer(c *tls.Certificate) error {
	if len(c.Leaf.DNSNames)+len(c.Leaf.IPAddresses) == 0 {
		return errors.New("the certificate has no subject alternative names, so no client would accept it")
	}
	return nil
}

func belongs(c *x509.Certificate, key crypto.Signer) bool {
	k, ok := key.Public().(interface{ Equal(crypto.PublicKey) bool })
	return ok && k.Equal(c.PublicKey)
}

func split(text string) (chain []*x509.Certificate, key crypto.Signer, err error) {
	for rest := []byte(text); ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			return chain, key, nil
		}
		switch {
		case b.Type == pemCertificate:
			c, err := x509.ParseCertificate(b.Bytes)
			if err != nil {
				return nil, nil, fmt.Errorf("certificate %d: %w", len(chain)+1, err)
			}
			chain = append(chain, c)
		case b.Type == "ENCRYPTED PRIVATE KEY" || strings.Contains(b.Headers["Proc-Type"], "ENCRYPTED"):
			return nil, nil, errors.New("the private key has a passphrase; remove it first: openssl pkey -in key.pem")
		case strings.HasSuffix(b.Type, pemKey):
			if key != nil {
				return nil, nil, errors.New("there is more than one private key")
			}
			if key, err = parseKey(b.Bytes); err != nil {
				return nil, nil, err
			}
		}
	}
}

func parseKey(der []byte) (crypto.Signer, error) {
	if k, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		if s, ok := k.(crypto.Signer); ok {
			return s, nil
		}
		return nil, errors.New("this kind of private key cannot be used for certificates")
	}
	if k, err := x509.ParseECPrivateKey(der); err == nil {
		return k, nil
	}
	k, err := x509.ParsePKCS1PrivateKey(der)
	if err != nil {
		return nil, errors.New("the private key is damaged or of an unknown kind")
	}
	return k, nil
}

func encodeKey(k crypto.Signer) (string, error) {
	der, err := x509.MarshalPKCS8PrivateKey(k)
	return string(pem.EncodeToMemory(&pem.Block{Type: pemKey, Bytes: der})), err
}

func encodeChain(chain []*x509.Certificate) string {
	var b bytes.Buffer
	for _, c := range chain {
		_ = pem.Encode(&b, &pem.Block{Type: pemCertificate, Bytes: c.Raw}) // a buffer takes everything
	}
	return b.String()
}

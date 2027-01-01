package n3dscrypt

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // some certificates are signed with SHA-1
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strings"
)

// ErrInvalidCerts is returned when a certificate chain or certs.db cannot
// be parsed, or does not hold the certificates a CIA needs.
var ErrInvalidCerts = errors.New("n3dscrypt: invalid certificates")

// Signature types.
const (
	sigRSA4096SHA1   = 0x10000
	sigRSA2048SHA1   = 0x10001
	sigECDSASHA1     = 0x10002
	sigRSA4096SHA256 = 0x10003
	sigRSA2048SHA256 = 0x10004
	sigECDSASHA256   = 0x10005
)

// Public key types.
const (
	keyRSA4096 = 0
	keyRSA2048 = 1
	keyECDSA   = 2
)

const (
	nameSize = 0x40
	rootName = "Root"
)

// signatureSize returns the length of a signature of type typ, and its size
// including the type and padding, which is also the offset of the signed
// data.
func signatureSize(typ uint32) (int, int, bool) {
	switch typ {
	case sigRSA4096SHA1, sigRSA4096SHA256:
		return 0x200, 4 + 0x200 + 0x3c, true
	case sigRSA2048SHA1, sigRSA2048SHA256:
		return 0x100, 4 + 0x100 + 0x3c, true
	case sigECDSASHA1, sigECDSASHA256:
		return 0x3c, 4 + 0x3c + 0x40, true
	default:
		return 0, 0, false
	}
}

// publicKeySize returns the size of a public key of type typ, including
// padding.
func publicKeySize(typ uint32) (int, bool) {
	switch typ {
	case keyRSA4096:
		return 0x200 + 4 + 0x34, true
	case keyRSA2048:
		return 0x100 + 4 + 0x34, true
	case keyECDSA:
		return 0x3c + 0x3c, true
	default:
		return 0, false
	}
}

type cert struct {
	raw     []byte
	sigType uint32
	issuer  string
	name    string
	keyType uint32
	signed  []byte // the data the signature covers
	key     []byte // the public key, without padding
}

// fullName is the issuer of whatever this certificate signs.
func (c *cert) fullName() string { return c.issuer + "-" + c.name }

func cString(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}

	return string(b)
}

// parseCert parses the certificate at the start of b and returns its size.
func parseCert(b []byte) (*cert, error) {
	if len(b) < 4 {
		return nil, fmt.Errorf("%w: truncated certificate", ErrInvalidCerts)
	}

	sigType := binary.BigEndian.Uint32(b)

	_, sigSize, ok := signatureSize(sigType)
	if !ok {
		return nil, fmt.Errorf("%w: unknown signature type %#x", ErrInvalidCerts, sigType)
	}

	// The issuer, key type, name and expiration time follow the signature.
	header := sigSize + nameSize + 4 + nameSize + 4
	if len(b) < header {
		return nil, fmt.Errorf("%w: truncated certificate", ErrInvalidCerts)
	}

	keyType := binary.BigEndian.Uint32(b[sigSize+nameSize:])

	keySize, ok := publicKeySize(keyType)
	if !ok {
		return nil, fmt.Errorf("%w: unknown key type %#x", ErrInvalidCerts, keyType)
	}

	if len(b) < header+keySize {
		return nil, fmt.Errorf("%w: truncated certificate", ErrInvalidCerts)
	}

	raw := b[:header+keySize]

	return &cert{
		raw:     raw,
		sigType: sigType,
		issuer:  cString(raw[sigSize : sigSize+nameSize]),
		name:    cString(raw[sigSize+nameSize+4 : sigSize+nameSize+4+nameSize]),
		keyType: keyType,
		signed:  raw[sigSize:],
		key:     raw[header:],
	}, nil
}

// rsaKey returns the certificate's RSA public key.
func (c *cert) rsaKey() (*rsa.PublicKey, bool) {
	var n int

	switch c.keyType {
	case keyRSA4096:
		n = 0x200
	case keyRSA2048:
		n = 0x100
	default:
		return nil, false
	}

	e := binary.BigEndian.Uint32(c.key[n:])

	return &rsa.PublicKey{N: new(big.Int).SetBytes(c.key[:n]), E: int(e)}, true
}

// verify reports whether sig, a signature of type typ, is issuer's
// signature of signed.
func verify(issuer *cert, typ uint32, sig, signed []byte) bool {
	key, ok := issuer.rsaKey()
	if !ok {
		return false
	}

	switch typ {
	case sigRSA4096SHA1, sigRSA2048SHA1:
		sum := sha1.Sum(signed) //nolint:gosec

		return rsa.VerifyPKCS1v15(key, crypto.SHA1, sum[:], sig) == nil
	case sigRSA4096SHA256, sigRSA2048SHA256:
		sum := sha256.Sum256(signed)

		return rsa.VerifyPKCS1v15(key, crypto.SHA256, sum[:], sig) == nil
	default:
		return false
	}
}

// signedBy reports whether issuer signed c.
func (c *cert) signedBy(issuer *cert) bool {
	if c.issuer != issuer.fullName() {
		return false
	}

	n, _, _ := signatureSize(c.sigType)

	return verify(issuer, c.sigType, c.raw[4:4+n], c.signed)
}

// Certs holds the certificate chain that a CIA carries: the certificate
// authority (CA) and the certificates it issued for signing tickets (XS)
// and title metadata (CP). The same retail certificates are on every
// console, in its certs.db file.
type Certs struct {
	ca, xs, cp *cert
}

// ParseCertChain finds the certificates a CIA needs in b, which holds one
// or more certificates back to back, such as the certificate chain of an
// existing CIA. The XS and CP certificates must be signed by the CA.
func ParseCertChain(b []byte) (*Certs, error) {
	all, err := parseCerts(b)
	if err != nil {
		return nil, err
	}

	return chooseCerts(all)
}

func parseCerts(b []byte) ([]*cert, error) {
	var all []*cert

	for len(b) > 0 {
		c, err := parseCert(b)
		if err != nil {
			return nil, err
		}

		all = append(all, c)
		b = b[len(c.raw):]
	}

	return all, nil
}

// findCert returns the first certificate in all whose name starts with
// prefix and that issuer signed.
func findCert(all []*cert, prefix string, issuer *cert) *cert {
	for _, c := range all {
		if strings.HasPrefix(c.name, prefix) && c.signedBy(issuer) {
			return c
		}
	}

	return nil
}

func chooseCerts(all []*cert) (*Certs, error) {
	// There is no root certificate to check the CA's signature with.
	for _, ca := range all {
		if ca.issuer != rootName || !strings.HasPrefix(ca.name, "CA") {
			continue
		}

		if xs, cp := findCert(all, "XS", ca), findCert(all, "CP", ca); xs != nil && cp != nil {
			return &Certs{ca: ca, xs: xs, cp: cp}, nil
		}
	}

	return nil, fmt.Errorf("%w: no CA with valid XS and CP certificates", ErrInvalidCerts)
}

// chain returns the certificate chain in the order a CIA stores it.
func (c *Certs) chain() []byte {
	return bytes.Join([][]byte{c.ca.raw, c.xs.raw, c.cp.raw}, nil)
}

// certsDBLimit is far larger than any certs.db.
const certsDBLimit = 1 << 20

// ReadCertsDB reads the certificate chain from a console's certs.db file,
// found in the console's NAND as /dbs/certs.db.
func ReadCertsDB(r io.Reader) (*Certs, error) {
	b, err := io.ReadAll(io.LimitReader(r, certsDBLimit+1))
	if err != nil {
		return nil, fmt.Errorf("n3dscrypt: reading certs.db: %w", err)
	}

	if len(b) > certsDBLimit {
		return nil, fmt.Errorf("%w: certs.db too large", ErrInvalidCerts)
	}

	data, err := readDIFF(b)
	if err != nil {
		return nil, err
	}

	if string(data[:4]) != "CERT" {
		return nil, fmt.Errorf("%w: not a certificate database", ErrInvalidCerts)
	}

	all, err := parseCerts(data[0x10:])
	if err != nil {
		return nil, err
	}

	return chooseCerts(all)
}

package n3dscrypt

import (
	"fmt"
	"io"
)

// State describes the form of a ROM.
type State int

// The possible states of a ROM.
const (
	// None means the input is not an NCSD or NCCH image, or is too short
	// to tell; it is passed through unchanged.
	None State = iota
	// Encrypted means the first partition is encrypted.
	Encrypted
	// Decrypted means the first partition is decrypted.
	Decrypted
)

func (s State) String() string {
	switch s {
	case None:
		return "none"
	case Encrypted:
		return "encrypted"
	case Decrypted:
		return "decrypted"
	default:
		return fmt.Sprintf("State(%d)", int(s))
	}
}

// Option configures a Reader.
type Option func(*converter)

// WithMethod sets the encryption method used by NewEncryptReader for every
// partition. By default the first partition of a cartridge image uses the
// method recorded in the image's copy of its header, and other partitions
// the method in their own header, which is MethodOriginal if decrypting
// cleared it.
func WithMethod(m Method) Option {
	return func(c *converter) {
		c.method = &m
	}
}

// Reader converts a 3DS ROM image as it is read. It accepts an NCSD image
// (.3ds or .cci) or a single NCCH partition (.cxi or .cfa); anything else
// is passed through unchanged. Partitions already in the wanted form are
// also passed through unchanged.
//
// The hashes stored in each converted partition are checked against its
// plaintext as it streams past, and a mismatch, usually caused by a wrong
// key, is returned as ErrHashMismatch.
type Reader struct {
	c      *converter
	prefix []byte
}

// NewDecryptReader returns a Reader that decrypts the image read from r.
func NewDecryptReader(r io.Reader, k *Keys) (*Reader, error) {
	return newReader(r, k, true)
}

// NewEncryptReader returns a Reader that encrypts the image read from r.
func NewEncryptReader(r io.Reader, k *Keys, opts ...Option) (*Reader, error) {
	return newReader(r, k, false, opts...)
}

func newReader(r io.Reader, k *Keys, decrypt bool, opts ...Option) (*Reader, error) {
	c := &converter{
		r:       r,
		keys:    k,
		decrypt: decrypt,
		buf:     make([]byte, bufferSize),
	}

	for _, o := range opts {
		o(c)
	}

	prefix, err := c.start()
	if err != nil {
		return nil, err
	}

	return &Reader{c: c, prefix: prefix}, nil
}

// State returns the form of the input, judged by its first partition.
func (r *Reader) State() State {
	return r.c.state
}

func (r *Reader) Read(p []byte) (int, error) {
	if len(r.prefix) > 0 {
		n := copy(p, r.prefix)
		r.prefix = r.prefix[n:]

		return n, nil
	}

	for len(r.c.out) == 0 {
		if err := r.c.fill(); err != nil {
			return 0, err
		}
	}

	n := copy(p, r.c.out)
	r.c.out = r.c.out[n:]

	return n, nil
}

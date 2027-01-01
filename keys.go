package n3dscrypt

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"strconv"
	"strings"
)

const (
	// Boot9Size is the size of a full ARM9 boot ROM dump, boot9.bin.
	Boot9Size = 0x10000
	// Boot9ProtectedSize is the size of a dump of only the protected half
	// of the ARM9 boot ROM, sometimes named boot9_prot.bin.
	Boot9ProtectedSize = 0x8000

	// boot9KeyXOffset is where the boot ROM's KeyX for keyslots
	// 0x2C-0x2F sits in a full dump.
	boot9KeyXOffset = 0xd9d0

	keySize = 16
)

// Slot is an AES keyslot.
type Slot uint8

// The keyslots used to encrypt NCCH partitions.
const (
	// Slot2C is the original NCCH key, used by every encrypted partition.
	Slot2C Slot = 0x2c
	// Slot25 is the key introduced with system version 7.0.
	Slot25 Slot = 0x25
	// Slot18 is the New 3DS key introduced with system version 9.3.
	Slot18 Slot = 0x18
	// Slot1B is the New 3DS key introduced with system version 9.6.
	Slot1B Slot = 0x1b
)

var (
	// ErrInvalidKey is returned when key material is the wrong size or
	// cannot be parsed.
	ErrInvalidKey = errors.New("n3dscrypt: invalid key")
	// ErrMissingKey is returned when a partition needs a KeyX that has not
	// been loaded.
	ErrMissingKey = errors.New("n3dscrypt: missing key")
)

// Keys holds the KeyX values needed to convert NCCH partitions. The KeyY
// for each partition comes from the partition itself.
type Keys struct {
	keyX map[Slot][keySize]byte
}

// NewKeys returns an empty set of keys.
func NewKeys() *Keys {
	return &Keys{keyX: make(map[Slot][keySize]byte)}
}

// SetKeyX sets the KeyX for slot.
func (k *Keys) SetKeyX(slot Slot, key []byte) error {
	if len(key) != keySize {
		return fmt.Errorf("%w: KeyX for slot %#02x is %d bytes", ErrInvalidKey, uint8(slot), len(key))
	}

	k.keyX[slot] = [keySize]byte(key)

	return nil
}

// LoadBoot9 loads the KeyX for Slot2C from an ARM9 boot ROM dump, either
// the full Boot9Size bytes or just the protected Boot9ProtectedSize half.
func (k *Keys) LoadBoot9(b []byte) error {
	var offset int

	switch len(b) {
	case Boot9Size:
		offset = boot9KeyXOffset
	case Boot9ProtectedSize:
		offset = boot9KeyXOffset - Boot9ProtectedSize
	default:
		return fmt.Errorf("%w: boot ROM is %d bytes", ErrInvalidKey, len(b))
	}

	return k.SetKeyX(Slot2C, b[offset:offset+keySize])
}

// ReadBoot9 is like LoadBoot9 but reads the boot ROM from r.
func (k *Keys) ReadBoot9(r io.Reader) error {
	b, err := io.ReadAll(io.LimitReader(r, Boot9Size+1))
	if err != nil {
		return fmt.Errorf("n3dscrypt: reading boot ROM: %w", err)
	}

	return k.LoadBoot9(b)
}

// ReadKeyFile loads every KeyX from an aes_keys.txt file, as used by Citra
// and its successors. Lines look like slot0x25KeyX=<32 hex digits>; blank
// lines, comments starting with # and other keys are ignored. A file may be
// split into sections by lines such as :AES or :RSA, in which case only the
// AES section is read.
func (k *Keys) ReadKeyFile(r io.Reader) error {
	s := bufio.NewScanner(r)
	aes := true

	for line := 1; s.Scan(); line++ {
		if section, ok := strings.CutPrefix(strings.TrimSpace(s.Text()), ":"); ok {
			aes = strings.EqualFold(strings.TrimSpace(section), "AES")

			continue
		}

		if !aes {
			continue
		}

		slot, key, err := parseKeyLine(s.Text())
		if err != nil {
			return fmt.Errorf("line %d: %w", line, err)
		}

		if key == nil {
			continue
		}

		if err := k.SetKeyX(slot, key); err != nil {
			return fmt.Errorf("line %d: %w", line, err)
		}
	}

	if err := s.Err(); err != nil {
		return fmt.Errorf("n3dscrypt: reading key file: %w", err)
	}

	return nil
}

// parseKeyLine parses one line of an aes_keys.txt file, returning a nil key
// for lines that do not hold a KeyX.
func parseKeyLine(text string) (Slot, []byte, error) {
	text = strings.TrimSpace(text)
	if text == "" || strings.HasPrefix(text, "#") {
		return 0, nil, nil
	}

	name, value, ok := strings.Cut(text, "=")
	if !ok {
		return 0, nil, fmt.Errorf("%w: missing =", ErrInvalidKey)
	}

	name = strings.ToLower(strings.TrimSpace(name))

	slot, ok := strings.CutSuffix(name, "keyx")
	if !ok {
		return 0, nil, nil
	}

	if slot, ok = strings.CutPrefix(slot, "slot0x"); !ok {
		return 0, nil, nil
	}

	n, err := strconv.ParseUint(slot, 16, 8)
	if err != nil {
		return 0, nil, fmt.Errorf("%w: bad slot %q", ErrInvalidKey, slot)
	}

	key, err := hex.DecodeString(strings.TrimSpace(value))
	if err != nil {
		return 0, nil, fmt.Errorf("%w: %w", ErrInvalidKey, err)
	}

	return Slot(n), key, nil
}

func (k *Keys) get(slot Slot) ([keySize]byte, error) {
	var (
		x  [keySize]byte
		ok bool
	)

	if k != nil {
		x, ok = k.keyX[slot]
	}

	if !ok {
		return x, fmt.Errorf("%w: KeyX for slot %#02x", ErrMissingKey, uint8(slot))
	}

	return x, nil
}

type uint128 struct {
	hi, lo uint64
}

func load128(b [keySize]byte) uint128 {
	return uint128{binary.BigEndian.Uint64(b[:8]), binary.BigEndian.Uint64(b[8:])}
}

func (x uint128) bytes() [keySize]byte {
	var b [keySize]byte

	binary.BigEndian.PutUint64(b[:8], x.hi)
	binary.BigEndian.PutUint64(b[8:], x.lo)

	return b
}

func (x uint128) rotateLeft(n uint) uint128 {
	n %= 128
	if n >= 64 {
		x.hi, x.lo = x.lo, x.hi
		n -= 64
	}

	if n == 0 {
		return x
	}

	return uint128{x.hi<<n | x.lo>>(64-n), x.lo<<n | x.hi>>(64-n)}
}

func (x uint128) xor(y uint128) uint128 {
	return uint128{x.hi ^ y.hi, x.lo ^ y.lo}
}

func (x uint128) add(y uint128) uint128 {
	lo, carry := bits.Add64(x.lo, y.lo, 0)
	hi, _ := bits.Add64(x.hi, y.hi, carry)

	return uint128{hi, lo}
}

const (
	scramblerHi = 0x1ff9e9aac5fe0408
	scramblerLo = 0x024591dc5d52768a
)

// scramble derives a normal key from a KeyX and KeyY the way the 3DS AES
// engine does for keyslots 0x04-0x3F.
func scramble(keyX, keyY [keySize]byte) [keySize]byte {
	x, y := load128(keyX), load128(keyY)

	return x.rotateLeft(2).xor(y).add(uint128{scramblerHi, scramblerLo}).rotateLeft(87).bytes()
}

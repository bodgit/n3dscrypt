package n3dscrypt

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math/big"
	mrand "math/rand/v2"
	"slices"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newRand(t *testing.T) *mrand.Rand {
	t.Helper()

	var seed [32]byte

	_, err := rand.Read(seed[:])
	require.NoError(t, err)

	t.Logf("seed %x", seed)

	return mrand.New(mrand.NewChaCha8(seed)) //nolint:gosec
}

type readerFunc func(io.Reader, *Keys, ...Option) (*Reader, error)

func decrypt(r io.Reader, k *Keys, _ ...Option) (*Reader, error) { return NewDecryptReader(r, k) }

func convert(
	t *testing.T, fn readerFunc, k *Keys, in []byte, wrap func(io.Reader) io.Reader, opts ...Option,
) ([]byte, State, error) {
	t.Helper()

	r, err := fn(wrap(bytes.NewReader(in)), k, opts...)
	if err != nil {
		return nil, None, err
	}

	out, err := io.ReadAll(r)

	return out, r.State(), err
}

func identity(r io.Reader) io.Reader { return r }

func TestScramble(t *testing.T) {
	t.Parallel()

	rng := newRand(t)

	mask := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 128), big.NewInt(1))
	rol := func(x *big.Int, n uint) *big.Int {
		l := new(big.Int).Lsh(x, n)
		r := new(big.Int).Rsh(x, 128-n)

		return l.Or(l, r).And(l, mask)
	}

	c, _ := new(big.Int).SetString("1ff9e9aac5fe0408024591dc5d52768a", 16)

	for range 100 {
		var x, y [keySize]byte

		fill(rng, x[:])
		fill(rng, y[:])

		want := rol(new(big.Int).SetBytes(x[:]), 2)
		want.Xor(want, new(big.Int).SetBytes(y[:])).Add(want, c).And(want, mask)
		want = rol(want, 87)

		got := scramble(x, y)
		assert.Equal(t, want.FillBytes(make([]byte, keySize)), got[:])
	}
}

func TestRoundTrip(t *testing.T) {
	t.Parallel()

	rng := newRand(t)
	keys := testKeys(rng)

	wraps := map[string]func(io.Reader) io.Reader{
		"whole":    identity,
		"onebyte":  iotest.OneByteReader,
		"dataerr":  iotest.DataErrReader,
		"halfread": iotest.HalfReader,
	}

	for _, method := range []Method{MethodOriginal, Method7x, MethodNew93, MethodNew96} {
		for _, version := range []uint16{0, 1, 2} {
			images := map[string]testImage{
				"ncsd": buildNCSD(rng, keys,
					testPart{method: method, version: version, exefs: true, romfs: true},
					testPart{method: method, version: version, romfs: true},
				),
				"ncch": buildNCCH(rng, keys, testPart{method: method, version: version, exefs: true, romfs: true}),
			}

			for kind, img := range images {
				for wname, wrap := range wraps {
					t.Run(fmt.Sprintf("%s/v%d/%s/%s", method, version, kind, wname), func(t *testing.T) {
						t.Parallel()

						out, state, err := convert(t, decrypt, keys, img.encrypted, wrap)
						require.NoError(t, err)
						assert.Equal(t, Encrypted, state)
						assert.True(t, bytes.Equal(img.decrypted, out), "decrypted image differs")

						out, state, err = convert(t, NewEncryptReader, keys, img.decrypted, wrap, WithMethod(method))
						require.NoError(t, err)
						assert.Equal(t, Decrypted, state)
						assert.True(t, bytes.Equal(img.encrypted, out), "encrypted image differs")

						// Already in the wanted form.
						out, state, err = convert(t, decrypt, keys, img.decrypted, wrap)
						require.NoError(t, err)
						assert.Equal(t, Decrypted, state)
						assert.True(t, bytes.Equal(img.decrypted, out))

						out, state, err = convert(t, NewEncryptReader, keys, img.encrypted, wrap)
						require.NoError(t, err)
						assert.Equal(t, Encrypted, state)
						assert.True(t, bytes.Equal(img.encrypted, out))
					})
				}
			}
		}
	}
}

func TestMethodFromHeader(t *testing.T) {
	t.Parallel()

	rng := newRand(t)
	keys := testKeys(rng)
	img := buildNCCH(rng, keys, testPart{method: Method7x, exefs: true, romfs: true})

	// A decrypted image that still records its method needs no option.
	dec := slices.Clone(img.decrypted)
	dec[ncchFlags+flagMethod] = byte(Method7x)

	out, _, err := convert(t, NewEncryptReader, keys, dec, identity)
	require.NoError(t, err)
	assert.True(t, bytes.Equal(img.encrypted, out))

	// Without it, the original method is used and the image differs.
	out, _, err = convert(t, NewEncryptReader, keys, img.decrypted, identity)
	require.NoError(t, err)
	assert.False(t, bytes.Equal(img.encrypted, out))
}

func TestMethodFromCardCopy(t *testing.T) {
	t.Parallel()

	rng := newRand(t)
	keys := testKeys(rng)

	for _, method := range []Method{MethodOriginal, Method7x, MethodNew93, MethodNew96} {
		// Like a cartridge, only the first partition uses the method.
		img := buildNCSD(rng, keys,
			testPart{method: method, exefs: true, romfs: true},
			testPart{method: MethodOriginal, romfs: true},
		)

		out, state, err := convert(t, NewEncryptReader, keys, img.decrypted, identity)
		require.NoError(t, err)
		assert.Equal(t, Decrypted, state)
		assert.True(t, bytes.Equal(img.encrypted, out), method)

		// The copy is only used if it matches the partition.
		dec := slices.Clone(img.decrypted)
		dec[ncsdCardCopy+ncchPartitionID-magicOffset] ^= 0xff
		out, _, err = convert(t, NewEncryptReader, keys, dec, identity)
		require.NoError(t, err)
		assert.Equal(t, method == MethodOriginal, bytes.Equal(img.encrypted[0x4000:], out[0x4000:]), method)
	}
}

func TestFixedKey(t *testing.T) {
	t.Parallel()

	rng := newRand(t)
	keys := testKeys(rng)
	img := buildNCCH(rng, keys, testPart{fixed: true, exefs: true, romfs: true})

	out, state, err := convert(t, decrypt, NewKeys(), img.encrypted, identity)
	require.NoError(t, err)
	assert.Equal(t, Encrypted, state)
	assert.True(t, bytes.Equal(img.decrypted, out))
}

func TestNone(t *testing.T) {
	t.Parallel()

	rng := newRand(t)
	keys := testKeys(rng)

	for _, size := range []int{0, 1, headerSize - 1, headerSize, 0x10000} {
		in := make([]byte, size)
		fill(rng, in)

		for _, fn := range []readerFunc{decrypt, NewEncryptReader} {
			out, state, err := convert(t, fn, keys, in, identity)
			require.NoError(t, err)
			assert.Equal(t, None, state)
			assert.Equal(t, in, out)
		}
	}
}

func TestErrors(t *testing.T) {
	t.Parallel()

	rng := newRand(t)
	keys := testKeys(rng)

	ncsd := buildNCSD(rng, keys, testPart{method: Method7x, exefs: true, romfs: true})
	ncch := buildNCCH(rng, keys, testPart{method: Method7x, exefs: true, romfs: true})

	only2C := NewKeys()
	x, _ := keys.get(Slot2C)
	require.NoError(t, only2C.SetKeyX(Slot2C, x[:]))

	wrong := testKeys(rng)
	require.NoError(t, wrong.SetKeyX(Slot2C, x[:]))

	seeded := slices.Clone(ncch.encrypted)
	seeded[ncchFlags+flagBits] |= bitSeed

	badMethod := slices.Clone(ncch.encrypted)
	badMethod[ncchFlags+flagMethod] = 0x7f

	badPartition := slices.Clone(ncsd.encrypted)
	badPartition[0x4000+magicOffset] = 'X'

	badExeFS := slices.Clone(ncch.decrypted)
	badExeFS[0xa00+14] = 0xff // .code size runs past the ExeFS
	sum := sha256.Sum256(badExeFS[0xa00:0xc00])
	copy(badExeFS[ncchExeFSHash:], sum[:])

	tests := map[string]struct {
		keys *Keys
		in   []byte
		fn   readerFunc
		err  error
	}{
		"missing key":     {only2C, ncsd.encrypted, decrypt, ErrMissingKey},
		"wrong key":       {wrong, ncsd.encrypted, decrypt, ErrHashMismatch},
		"wrong key ncch":  {wrong, ncch.encrypted, decrypt, ErrHashMismatch},
		"seed":            {keys, seeded, decrypt, ErrUnsupported},
		"method":          {keys, badMethod, decrypt, ErrUnsupported},
		"partition":       {keys, badPartition, decrypt, ErrInvalidNCCH},
		"exefs":           {keys, badExeFS, NewEncryptReader, ErrInvalidNCCH},
		"truncated":       {keys, ncsd.encrypted[:0x4000+0x1000], decrypt, io.ErrUnexpectedEOF},
		"truncated hdr":   {keys, ncsd.encrypted[:0x4000+0x100], decrypt, io.ErrUnexpectedEOF},
		"truncated ncch":  {keys, ncch.decrypted[:len(ncch.decrypted)-1], NewEncryptReader, io.ErrUnexpectedEOF},
		"corrupt exefs":   {keys, corrupt(ncch.decrypted, 0xc00), NewEncryptReader, ErrHashMismatch},
		"corrupt romfs":   {keys, corrupt(ncch.encrypted, len(ncch.encrypted)-0x4000), decrypt, ErrHashMismatch},
		"corrupt exhdr":   {keys, corrupt(ncch.encrypted, 0x200), decrypt, ErrHashMismatch},
		"corrupt partial": {keys, corrupt(ncsd.decrypted, 0x4000+0xa00+0x200+0x1233), NewEncryptReader, ErrHashMismatch},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, _, err := convert(t, tc.fn, tc.keys, tc.in, identity, WithMethod(Method7x))
			require.ErrorIs(t, err, tc.err)
		})
	}
}

func TestReadError(t *testing.T) {
	t.Parallel()

	rng := newRand(t)
	keys := testKeys(rng)
	img := buildNCSD(rng, keys, testPart{exefs: true, romfs: true})
	errBoom := errors.New("boom") //nolint:err113

	for _, n := range []int{0, 0x100, 0x4100, 0x5000} {
		_, _, err := convert(t, decrypt, keys, img.encrypted, func(r io.Reader) io.Reader {
			return io.MultiReader(io.LimitReader(r, int64(n)), iotest.ErrReader(errBoom))
		})
		require.ErrorIs(t, err, errBoom, n)
	}
}

func corrupt(b []byte, off int) []byte {
	b = slices.Clone(b)
	b[off] ^= 0x01

	return b
}

func TestKeys(t *testing.T) {
	t.Parallel()

	rng := newRand(t)

	boot9 := make([]byte, Boot9Size, Boot9Size+1)
	fill(rng, boot9)

	k := NewKeys()
	require.NoError(t, k.ReadBoot9(bytes.NewReader(boot9)))
	x, err := k.get(Slot2C)
	require.NoError(t, err)
	assert.Equal(t, boot9[0xd9d0:0xd9e0], x[:])

	k = NewKeys()
	require.NoError(t, k.LoadBoot9(boot9[Boot9ProtectedSize:]))
	y, err := k.get(Slot2C)
	require.NoError(t, err)
	assert.Equal(t, x, y)

	require.ErrorIs(t, k.LoadBoot9(boot9[:100]), ErrInvalidKey)
	require.ErrorIs(t, k.ReadBoot9(bytes.NewReader(slices.Concat(boot9, []byte{0}))), ErrInvalidKey)
	require.ErrorIs(t, k.SetKeyX(Slot25, []byte{1}), ErrInvalidKey)

	_, err = k.get(Slot25)
	require.ErrorIs(t, err, ErrMissingKey)
}

func TestReadKeyFile(t *testing.T) {
	t.Parallel()

	k := NewKeys()
	file := `# comment
slot0x25KeyX=000102030405060708090A0B0C0D0E0F

slot0x18KEYX = 101112131415161718191a1b1c1d1e1f
slot0x2CKeyY=FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF
generator=0123
`
	require.NoError(t, k.ReadKeyFile(strings.NewReader(file)))

	x, err := k.get(Slot25)
	require.NoError(t, err)
	assert.Equal(t, [keySize]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}, x)

	x, err = k.get(Slot18)
	require.NoError(t, err)
	assert.Equal(t, byte(0x1f), x[15])

	k = NewKeys()
	sections := `:RSA
modulus=00
:AES
slot0x1BKeyX=202122232425262728292a2b2c2d2e2f
:ECC
slot0x25KeyX=nonsense
`
	require.NoError(t, k.ReadKeyFile(strings.NewReader(sections)))

	x, err = k.get(Slot1B)
	require.NoError(t, err)
	assert.Equal(t, byte(0x2f), x[15])

	_, err = k.get(Slot25)
	require.ErrorIs(t, err, ErrMissingKey)

	for _, bad := range []string{"slot0x25KeyX", "slot0x25KeyX=zz", "slot0x25KeyX=00", "slot0xZZKeyX=00"} {
		require.ErrorIs(t, k.ReadKeyFile(strings.NewReader(bad)), ErrInvalidKey, bad)
	}
}

func TestState(t *testing.T) {
	t.Parallel()

	for s, want := range map[State]string{None: "none", Encrypted: "encrypted", Decrypted: "decrypted"} {
		assert.Equal(t, want, s.String())
	}

	assert.Equal(t, "7.x", Method7x.String())
	assert.Equal(t, "unknown (0x7f)", Method(0x7f).String())
}

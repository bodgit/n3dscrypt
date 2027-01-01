package main

import (
	"archive/zip"
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	mrand "math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	"github.com/bodgit/n3dscrypt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	cmdDecrypt = "decrypt"
	cmdEncrypt = "encrypt"
	cmdInfo    = "info"
	cmdCIA     = "cia"

	testTitle = "0004000000123400"
	flagBoot9 = "--boot9"
	readme    = "readme.txt"
	info7x    = "decrypted, encrypts with method 7.x; title " + testTitle + ", product CTR-P-TEST"
)

// fixture is random keys, a test certificate chain and a fake decrypted
// cartridge image, originally encrypted with the 7.x method. None of the
// keys are real; the library tests check against real ROMs.
type fixture struct {
	dir       string
	boot9     string
	keys      string
	certs     string
	decrypted []byte
}

func fill(rng *mrand.Rand, b []byte) {
	for i := range b {
		b[i] = byte(rng.UintN(256)) //nolint:gosec
	}
}

func roundUp(n, m int) int { return (n + m - 1) / m * m }

// buildNCCH builds a decrypted executable NCCH partition with an extended
// header, an ExeFS holding .code and icon, and a RomFS, with every hash
// filled in.
func buildNCCH(rng *mrand.Rand) []byte {
	b := make([]byte, 0x200, 0x10000)
	fill(rng, b[:0x100])
	copy(b[0x100:], "NCCH")
	fill(rng, b[0x108:0x110])
	binary.LittleEndian.PutUint64(b[0x118:], 0x0004000000123400)
	copy(b[0x150:], "CTR-P-TEST")

	exheader := make([]byte, 0x800)
	fill(rng, exheader)
	sum := sha256.Sum256(exheader[:0x400])
	copy(b[0x160:], sum[:])
	binary.LittleEndian.PutUint32(b[0x180:], 0x400)
	b = append(b, exheader...)

	b = appendExeFS(rng, b)

	b = append(b, make([]byte, roundUp(len(b), 0x1000)-len(b))...)
	romfs := make([]byte, 0x4000)
	fill(rng, romfs)
	sum = sha256.Sum256(romfs[:0x200])
	copy(b[0x1e0:], sum[:])
	binary.LittleEndian.PutUint32(b[0x1b0:], uint32(len(b)/0x200)) //nolint:gosec
	binary.LittleEndian.PutUint32(b[0x1b4:], 0x4000/0x200)
	binary.LittleEndian.PutUint32(b[0x1b8:], 1)
	b = append(b, romfs...)

	binary.LittleEndian.PutUint32(b[0x104:], uint32(len(b)/0x200)) //nolint:gosec
	b[0x188+7] = bitNoCrypto

	return b
}

// appendExeFS appends an ExeFS holding .code and icon to the partition b.
func appendExeFS(rng *mrand.Rand, b []byte) []byte {
	exefs := len(b)
	hdr := make([]byte, 0x200)
	data := []byte{}

	for i, f := range []struct {
		name string
		size int
	}{{".code", 0x1234}, {"icon", 0x36c0}} {
		content := make([]byte, f.size)
		fill(rng, content)

		copy(hdr[i*0x10:], f.name)
		binary.LittleEndian.PutUint32(hdr[i*0x10+8:], uint32(len(data))) //nolint:gosec
		binary.LittleEndian.PutUint32(hdr[i*0x10+12:], uint32(f.size))   //nolint:gosec

		sum := sha256.Sum256(content)
		copy(hdr[0x200-(i+1)*0x20:], sum[:])

		data = append(data, content...)
		data = append(data, make([]byte, roundUp(f.size, 0x200)-f.size)...)
	}

	b = append(b, hdr...)
	b = append(b, data...)
	sum := sha256.Sum256(hdr)
	copy(b[0x1c0:], sum[:])
	binary.LittleEndian.PutUint32(b[0x1a0:], uint32(exefs/0x200))          //nolint:gosec
	binary.LittleEndian.PutUint32(b[0x1a4:], uint32((len(b)-exefs)/0x200)) //nolint:gosec
	binary.LittleEndian.PutUint32(b[0x1a8:], 1)

	return b
}

// buildNCSD wraps ncch in a cartridge image whose copy of the first
// partition's header says it was encrypted with method.
func buildNCSD(ncch []byte, method n3dscrypt.Method) []byte {
	b := make([]byte, 0x4000)
	copy(b[0x100:], "NCSD")
	binary.LittleEndian.PutUint32(b[0x120:], 0x4000/0x200)
	binary.LittleEndian.PutUint32(b[0x124:], uint32(len(ncch)/0x200)) //nolint:gosec

	card := b[ncsdCardCopy:]
	copy(card, ncch[0x100:0x200])
	card[0x88+flagMethod] = byte(method)
	card[0x88+flagBits] = 0

	return slices.Concat(b, ncch, slices.Repeat([]byte{0xff}, 0x1000))
}

func makeCert(sigType uint32, sigSize int, issuer, name string, pub *rsa.PublicKey, signer *rsa.PrivateKey) []byte {
	b := make([]byte, sigSize+0x40+4+0x40+4+0x138)
	binary.BigEndian.PutUint32(b, sigType)
	copy(b[sigSize:], issuer)
	binary.BigEndian.PutUint32(b[sigSize+0x40:], 1) // RSA-2048
	copy(b[sigSize+0x44:], name)
	key := b[sigSize+0x88:]
	pub.N.FillBytes(key[:0x100])
	binary.BigEndian.PutUint32(key[0x100:], uint32(pub.E)) //nolint:gosec

	if signer != nil {
		sum := sha256.Sum256(b[sigSize:])

		sig, err := rsa.SignPKCS1v15(nil, signer, crypto.SHA256, sum[:])
		if err != nil {
			panic(err)
		}

		copy(b[4:], sig)
	}

	return b
}

// testChain is a certificate chain signed by a random CA key, shared by
// every test as generating the key is slow.
var testChain = sync.OnceValue(func() []byte { //nolint:gochecknoglobals
	key, err := rsa.GenerateKey(rand.Reader, 2048) //nolint:mnd
	if err != nil {
		panic(err)
	}

	return slices.Concat(
		makeCert(0x10003, 0x240, "Root", "CA00000003", &key.PublicKey, nil),
		makeCert(0x10004, 0x140, "Root-CA00000003", "XS0000000c", &key.PublicKey, key),
		makeCert(0x10004, 0x140, "Root-CA00000003", "CP0000000b", &key.PublicKey, key),
	)
})

func newFixture(t *testing.T) fixture {
	t.Helper()

	rng := mrand.New(mrand.NewPCG(7, 8)) //nolint:gosec

	fx := fixture{dir: t.TempDir()}

	boot9 := make([]byte, n3dscrypt.Boot9Size)
	fill(rng, boot9)
	fx.boot9 = fx.write(t, "boot9.bin", boot9)

	keys := new(bytes.Buffer)

	for _, slot := range []string{"25", "18", "1B"} {
		x := make([]byte, 16)
		fill(rng, x)
		fmt.Fprintf(keys, "slot0x%sKeyX=%X\n", slot, x)
	}

	fx.keys = fx.write(t, "aes_keys.txt", keys.Bytes())
	fx.certs = fx.write(t, "certs.bin", testChain())
	fx.decrypted = buildNCSD(buildNCCH(rng), n3dscrypt.Method7x)

	return fx
}

func (fx fixture) write(t *testing.T, name string, b []byte) string {
	t.Helper()

	path := filepath.Join(fx.dir, name)
	require.NoError(t, os.WriteFile(path, b, 0o600))

	return path
}

func (fx fixture) path(name string) string {
	return filepath.Join(fx.dir, name)
}

func (fx fixture) zip(t *testing.T, name string, files map[string][]byte) string {
	t.Helper()

	buf := new(bytes.Buffer)
	zw := zip.NewWriter(buf)

	for n, b := range files {
		w, err := zw.Create(n)
		require.NoError(t, err)

		_, err = w.Write(b)
		require.NoError(t, err)
	}

	require.NoError(t, zw.Close())

	return fx.write(t, name, buf.Bytes())
}

// run runs the command with the fixture's keys.
func (fx fixture) run(t *testing.T, stdin []byte, args ...string) (string, string, error) {
	t.Helper()

	return runCommand(t, stdin, append([]string{flagBoot9, fx.boot9, "--keys", fx.keys}, args...)...)
}

// encrypted returns the fixture's image encrypted by the encrypt command.
func (fx fixture) encrypted(t *testing.T) []byte {
	t.Helper()

	dec := fx.write(t, "fixture-dec.3ds", fx.decrypted)
	enc := fx.path("fixture-enc.3ds")

	_, _, err := fx.run(t, nil, cmdEncrypt, dec, enc)
	require.NoError(t, err)

	return readBytes(t, enc)
}

func runCommand(t *testing.T, stdin []byte, args ...string) (string, string, error) {
	t.Helper()

	cmd := newRootCommand()

	stdout, stderr := new(bytes.Buffer), new(bytes.Buffer)

	cmd.SetOut(stdout)
	cmd.SetErr(stderr)
	cmd.SetArgs(args)

	if stdin != nil {
		r, w, err := os.Pipe()
		require.NoError(t, err)

		go func() {
			_, _ = w.Write(stdin)
			_ = w.Close()
		}()

		orig := os.Stdin
		os.Stdin = r

		defer func() {
			os.Stdin = orig
		}()
	}

	err := cmd.Execute()

	return stdout.String(), stderr.String(), err
}

func readBytes(t *testing.T, path string) []byte {
	t.Helper()

	b, err := os.ReadFile(path) //nolint:gosec
	require.NoError(t, err)

	return b
}

func TestConvert(t *testing.T) {
	t.Parallel()

	tests := map[string]string{
		"":         "7.x", // from the cartridge's copy of the header
		"original": "original",
		"7x":       "7.x",
		"new93":    "New 3DS 9.3",
		"New96":    "New 3DS 9.6",
	}

	for flag, method := range tests {
		t.Run(flag, func(t *testing.T) {
			t.Parallel()

			fx := newFixture(t)
			dec := fx.write(t, "dec.3ds", fx.decrypted)
			enc, back := fx.path("enc.3ds"), fx.path("back.3ds")

			args := []string{cmdEncrypt, dec, enc}
			if flag != "" {
				args = append(args, "--method", flag)
			}

			_, stderr, err := fx.run(t, nil, args...)
			require.NoError(t, err)
			assert.Empty(t, stderr)
			assert.NotEqual(t, fx.decrypted, readBytes(t, enc))

			stdout, _, err := runCommand(t, nil, cmdInfo, enc)
			require.NoError(t, err)
			assert.Equal(t, enc+": encrypted with method "+method+"; title "+testTitle+", product CTR-P-TEST\n", stdout)

			_, stderr, err = fx.run(t, nil, cmdDecrypt, enc, back)
			require.NoError(t, err)
			assert.Empty(t, stderr)
			assert.Equal(t, fx.decrypted, readBytes(t, back))
		})
	}
}

func TestConvertZip(t *testing.T) {
	t.Parallel()

	fx := newFixture(t)
	src := fx.zip(t, "game.zip", map[string][]byte{"game.3ds": fx.encrypted(t), readme: []byte("hi")})
	dst := fx.path("game.3ds")

	_, _, err := fx.run(t, nil, cmdDecrypt, src, dst)
	require.NoError(t, err)
	assert.Equal(t, fx.decrypted, readBytes(t, dst))
}

//nolint:paralleltest // replaces os.Stdin
func TestStdio(t *testing.T) {
	fx := newFixture(t)
	enc := fx.encrypted(t)

	stdout, _, err := fx.run(t, enc, cmdDecrypt, "-", "-")
	require.NoError(t, err)
	assert.Equal(t, fx.decrypted, []byte(stdout))

	want, _, err := fx.run(t, nil, cmdCIA, "-c", fx.certs, fx.write(t, "enc.3ds", enc), "-")
	require.NoError(t, err)

	stdout, _, err = fx.run(t, enc, cmdCIA, "-c", fx.certs, "-", "-")
	require.NoError(t, err)
	assert.Equal(t, want, stdout)

	stdout, _, err = runCommand(t, fx.decrypted, cmdInfo, "-")
	require.NoError(t, err)
	assert.Equal(t, "-: "+info7x+"\n", stdout)
}

func TestWarnings(t *testing.T) {
	t.Parallel()

	fx := newFixture(t)
	dec := fx.write(t, "dec.3ds", fx.decrypted)
	out := fx.path("out.3ds")

	_, stderr, err := fx.run(t, nil, cmdDecrypt, dec, out)
	require.NoError(t, err)
	assert.Equal(t, "warning: "+dec+": already decrypted, nothing to decrypt\n", stderr)
	assert.Equal(t, fx.decrypted, readBytes(t, out))

	none := fx.write(t, "none.3ds", []byte("not a ROM"))

	_, stderr, err = fx.run(t, nil, cmdEncrypt, none, out)
	require.NoError(t, err)
	assert.Contains(t, stderr, "not a 3DS ROM, copied unchanged")
	assert.Equal(t, []byte("not a ROM"), readBytes(t, out))
}

func TestInfo(t *testing.T) {
	t.Parallel()

	fx := newFixture(t)
	dec := fx.write(t, "dec.3ds", fx.decrypted)

	ncch := fx.decrypted[0x4000 : 0x4000+int(binary.LittleEndian.Uint32(fx.decrypted[0x124:]))*0x200]

	seed := slices.Clone(ncch)
	seed[0x188+flagBits] |= bitSeed

	fixed := slices.Clone(ncch)
	fixed[0x188+flagBits] = bitFixedKey

	badOffset := slices.Clone(fx.decrypted)
	binary.LittleEndian.PutUint32(badOffset[0x120:], 1)

	truncated := fx.decrypted[:0x3000]

	badMagic := slices.Clone(fx.decrypted)
	copy(badMagic[0x4100:], "XXXX")

	src := fx.zip(t, "set.zip", map[string][]byte{
		"game.cxi":      ncch,
		"seed.cxi":      seed,
		"fixed.cxi":     fixed,
		"offset.3ds":    badOffset,
		"truncated.3ds": truncated,
		"magic.3ds":     badMagic,
		"short.3ds":     {1, 2},
		readme:          nil,
	})

	// info needs no keys
	stdout, _, err := runCommand(t, nil, cmdInfo, dec, src)
	require.NoError(t, err)

	want := []string{
		dec + ": " + info7x,
		src + "/game.cxi: decrypted; title " + testTitle + ", product CTR-P-TEST",
		src + "/seed.cxi: decrypted, needs a seed (unsupported); title " + testTitle + ", product CTR-P-TEST",
		src + "/fixed.cxi: encrypted with the fixed key; title " + testTitle + ", product CTR-P-TEST",
		src + "/offset.3ds: not a 3DS ROM",
		src + "/truncated.3ds: not a 3DS ROM",
		src + "/magic.3ds: not a 3DS ROM",
		src + "/short.3ds: not a 3DS ROM",
	}

	for _, line := range want {
		assert.Contains(t, stdout, line+"\n")
	}

	assert.NotContains(t, stdout, readme)
}

func TestCIA(t *testing.T) {
	t.Parallel()

	fx := newFixture(t)
	enc := fx.encrypted(t)

	keys := n3dscrypt.NewKeys()
	require.NoError(t, keys.LoadBoot9(readBytes(t, fx.boot9)))

	certs, err := n3dscrypt.ParseCertChain(testChain())
	require.NoError(t, err)

	want := func(rom []byte) []byte {
		buf := new(bytes.Buffer)
		require.NoError(t, n3dscrypt.WriteCIA(buf, bytes.NewReader(rom), int64(len(rom)), certs, keys))

		return buf.Bytes()
	}

	dec := fx.write(t, "dec.3ds", fx.decrypted)
	encFile := fx.write(t, "enc.3ds", enc)
	encZip := fx.zip(t, "enc.zip", map[string][]byte{"enc.3ds": enc})

	tests := map[string]struct {
		args []string
		rom  []byte
	}{
		"decrypted":       {[]string{dec}, fx.decrypted},
		"encrypted":       {[]string{encFile}, enc},
		"zip":             {[]string{encZip}, enc},
		"decrypt":         {[]string{"--decrypt", encFile}, fx.decrypted},
		"decrypt zip":     {[]string{"-d", encZip}, fx.decrypted},
		"decrypt already": {[]string{"-d", dec}, fx.decrypted},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			out := filepath.Join(t.TempDir(), "out.cia")

			_, stderr, err := fx.run(t, nil, append([]string{cmdCIA, "-c", fx.certs}, append(tt.args, out)...)...)
			require.NoError(t, err)
			assert.Empty(t, stderr)
			assert.Equal(t, want(tt.rom), readBytes(t, out))
		})
	}
}

func TestErrors(t *testing.T) {
	t.Parallel()

	fx := newFixture(t)
	enc := fx.write(t, "enc.3ds", fx.encrypted(t))
	two := fx.zip(t, "two.zip", map[string][]byte{"a.3ds": fx.decrypted, "b.3ds": fx.decrypted})
	empty := fx.zip(t, "empty.zip", map[string][]byte{readme: nil})
	notZip := fx.write(t, "bad.zip", []byte("not a zip"))
	big := fx.write(t, "big.bin", make([]byte, maxCertsSize+1))
	missing := fx.path("missing.3ds")
	out := fx.path("out.3ds")

	// A certs.db with a broken DIFF container.
	db := make([]byte, 0x1000)
	copy(db[0x100:], "DIFF")
	badDB := fx.write(t, "certs.db", db)

	tests := map[string]struct {
		args []string
		err  error
	}{
		"same file":         {[]string{cmdDecrypt, enc, enc}, errSameFile},
		"cia same file":     {[]string{cmdCIA, "-c", fx.certs, enc, enc}, errSameFile},
		"many ROMs":         {[]string{cmdDecrypt, two, out}, errManyROMs},
		"no ROMs":           {[]string{cmdDecrypt, empty, out}, errNoROM},
		"not a zip":         {[]string{cmdDecrypt, notZip, out}, nil},
		"info not a zip":    {[]string{cmdInfo, notZip}, nil},
		"info missing":      {[]string{cmdInfo, missing}, os.ErrNotExist},
		"missing source":    {[]string{cmdDecrypt, missing, out}, os.ErrNotExist},
		"cia missing":       {[]string{cmdCIA, "-c", fx.certs, missing, out}, os.ErrNotExist},
		"cia missing zip":   {[]string{cmdCIA, "-c", fx.certs, "-d", missing, out}, os.ErrNotExist},
		"cia many ROMs":     {[]string{cmdCIA, "-c", fx.certs, two, out}, errManyROMs},
		"cia not a ROM":     {[]string{cmdCIA, "-c", fx.certs, fx.boot9, out}, nil},
		"bad boot9":         {[]string{flagBoot9, enc, cmdDecrypt, enc, out}, n3dscrypt.ErrInvalidKey},
		"missing boot9":     {[]string{flagBoot9, missing, cmdDecrypt, enc, out}, os.ErrNotExist},
		"missing key file":  {[]string{"--keys", missing, cmdDecrypt, enc, out}, os.ErrNotExist},
		"bad method":        {[]string{cmdEncrypt, "-m", "new100", enc, out}, errMethod},
		"no certs":          {[]string{cmdCIA, enc, out}, errNoCerts},
		"bad certs":         {[]string{cmdCIA, "-c", enc, enc, out}, n3dscrypt.ErrInvalidCerts},
		"bad certs.db":      {[]string{cmdCIA, "-c", badDB, enc, out}, n3dscrypt.ErrHashMismatch},
		"large certs":       {[]string{cmdCIA, "-c", big, enc, out}, errTooLarge},
		"missing certs":     {[]string{cmdCIA, "-c", missing, enc, out}, os.ErrNotExist},
		"missing info args": {[]string{cmdInfo}, nil},
		"missing target":    {[]string{cmdDecrypt, enc}, nil},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, stderr, err := fx.run(t, nil, tt.args...)
			require.Error(t, err)
			assert.Contains(t, stderr, "Error:")

			if tt.err != nil {
				require.ErrorIs(t, err, tt.err)
			}
		})
	}

	// Failed conversions mustn't leave a partial target behind
	_, err := os.Stat(out)
	require.ErrorIs(t, err, os.ErrNotExist)
}

func TestMissingKeys(t *testing.T) {
	t.Parallel()

	fx := newFixture(t)
	enc := fx.write(t, "enc.3ds", fx.encrypted(t))
	out := fx.path("out")

	for _, args := range [][]string{
		{cmdDecrypt, enc, out},
		{cmdCIA, "-c", fx.certs, enc, out},
		// the 7.x key is in the key file
		{flagBoot9, fx.boot9, cmdDecrypt, enc, out},
	} {
		_, _, err := runCommand(t, nil, args...)
		require.ErrorIs(t, err, n3dscrypt.ErrMissingKey)
		require.ErrorIs(t, err, errKeyHint)
	}

	_, err := os.Stat(out)
	require.ErrorIs(t, err, os.ErrNotExist)

	// A decrypted ROM needs no keys.
	_, _, err = runCommand(t, nil, cmdCIA, "-c", fx.certs, fx.write(t, "dec.3ds", fx.decrypted), out)
	require.NoError(t, err)
}

func TestEnvironment(t *testing.T) {
	fx := newFixture(t)
	enc := fx.write(t, "enc.3ds", fx.encrypted(t))

	t.Setenv(envPrefix+"_BOOT9", fx.boot9)
	t.Setenv(envPrefix+"_KEYS", fx.keys)
	t.Setenv(envPrefix+"_CERTS", fx.certs)

	_, _, err := runCommand(t, nil, cmdDecrypt, enc, fx.path("dec.3ds"))
	require.NoError(t, err)
	assert.Equal(t, fx.decrypted, readBytes(t, fx.path("dec.3ds")))

	_, _, err = runCommand(t, nil, cmdCIA, enc, fx.path("game.cia"))
	require.NoError(t, err)
	assert.Equal(t, "2020", hex.EncodeToString(readBytes(t, fx.path("game.cia"))[:2]))
}

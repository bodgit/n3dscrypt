package n3dscrypt_test

import (
	"archive/zip"
	"bufio"
	"bytes"
	"crypto/sha1" //nolint:gosec
	"encoding/hex"
	"encoding/xml"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	n3dscrypt "github.com/bodgit/n3dscrypt"
	"github.com/bodgit/sevenzip"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Environment variables used by TestNoIntro and TestCIA.
const (
	envBoot9        = "N3DSCRYPT_BOOT9"         // ARM9 boot ROM
	envKeys         = "N3DSCRYPT_KEYS"          // optional aes_keys.txt
	envEncryptedDAT = "N3DSCRYPT_ENCRYPTED_DAT" // Nintendo - Nintendo 3DS (Encrypted)
	envDecryptedDAT = "N3DSCRYPT_DECRYPTED_DAT" // Nintendo - Nintendo 3DS (Decrypted)
	envROMs         = "N3DSCRYPT_ROMS"          // directory of .3ds, .zip or .7z files
	envCerts        = "N3DSCRYPT_CERTS"         // a console's certs.db, for TestCIA
)

// peekSize is enough to reach the first partition's header.
const peekSize = 1 << 20

//nolint:gochecknoglobals
var methods = []n3dscrypt.Method{
	n3dscrypt.MethodOriginal, n3dscrypt.Method7x, n3dscrypt.MethodNew93, n3dscrypt.MethodNew96,
}

type datfile struct {
	Header struct {
		Version string `xml:"version"`
	} `xml:"header"`
	Game []struct {
		ID   string `xml:"id,attr"`
		Name string `xml:"name,attr"`
		ROM  []struct {
			Name string `xml:"name,attr"`
			SHA1 string `xml:"sha1,attr"`
		} `xml:"rom"`
	} `xml:"game"`
}

// set maps ROMs to SHA1 and back for one datfile. A ROM is keyed by its
// game's No-Intro id, which survives renames so datfiles of slightly
// different dates still pair up, plus the ROM name minus the game name.
type set struct {
	version string            // datfile version
	sha1    map[string]string // key to SHA1
	key     map[string]string // SHA1 to key
	display map[string]string // key to game and ROM name
}

func romKey(id, game, rom string) string {
	if id == "" {
		id = game
	}

	return id + ":" + strings.TrimPrefix(rom, game)
}

func loadDAT(t *testing.T, file string) set {
	t.Helper()

	b, err := os.ReadFile(file) //nolint:gosec
	require.NoError(t, err)

	var dat datfile
	require.NoError(t, xml.Unmarshal(b, &dat))

	s := set{
		version: dat.Header.Version,
		sha1:    make(map[string]string),
		key:     make(map[string]string),
		display: make(map[string]string),
	}

	for _, g := range dat.Game {
		for _, r := range g.ROM {
			sum := strings.ToLower(r.SHA1)
			key := romKey(g.ID, g.Name, r.Name)
			s.sha1[key] = sum
			s.key[sum] = key
			s.display[key] = g.Name + "/" + r.Name
		}
	}

	require.NotEmpty(t, s.sha1, file)

	return s
}

func getenv(t *testing.T, name string) string {
	t.Helper()

	v := os.Getenv(name)
	if v == "" {
		t.Skipf("%s not set", name)
	}

	return v
}

func loadKeys(t *testing.T, encrypted set) *n3dscrypt.Keys {
	t.Helper()

	b, err := os.ReadFile(getenv(t, envBoot9))
	require.NoError(t, err)

	sum := sha1.Sum(b) //nolint:gosec
	if key, ok := encrypted.key[hex.EncodeToString(sum[:])]; ok {
		t.Logf("using %s", encrypted.display[key])
	} else {
		t.Log("boot ROM is not in the datfile, it can't be verified")
	}

	k := n3dscrypt.NewKeys()
	require.NoError(t, k.LoadBoot9(b))

	if file := os.Getenv(envKeys); file != "" {
		f, err := os.Open(file) //nolint:gosec
		require.NoError(t, err)

		defer func() {
			_ = f.Close()
		}()

		require.NoError(t, k.ReadKeyFile(f))
	}

	return k
}

type opener struct {
	name string
	open func() (io.ReadCloser, error)
}

func archiveOpeners[F any](files []F, name func(F) string, open func(F) func() (io.ReadCloser, error)) []opener {
	openers := make([]opener, 0, len(files))
	for _, f := range files {
		openers = append(openers, opener{name(f), open(f)})
	}

	return openers
}

// walkROMs calls fn for every ROM file found under dir, including those
// within ZIP and 7-Zip archives.
func walkROMs(t *testing.T, dir string, fn func(path string, open func() ([]opener, io.Closer, error))) {
	t.Helper()

	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}

		switch strings.ToLower(filepath.Ext(path)) {
		case ".3ds", ".cci", ".cxi", ".cfa":
			fn(path, func() ([]opener, io.Closer, error) {
				return []opener{{filepath.Base(path), func() (io.ReadCloser, error) {
					return os.Open(path) //nolint:gosec
				}}}, io.NopCloser(nil), nil
			})
		case ".zip":
			fn(path, func() ([]opener, io.Closer, error) {
				zr, err := zip.OpenReader(path)
				if err != nil {
					return nil, nil, err //nolint:wrapcheck
				}

				return archiveOpeners(zr.File,
					func(f *zip.File) string { return f.Name },
					func(f *zip.File) func() (io.ReadCloser, error) { return f.Open }), zr, nil
			})
		case ".7z":
			fn(path, func() ([]opener, io.Closer, error) {
				sr, err := sevenzip.OpenReader(path)
				if err != nil {
					return nil, nil, err //nolint:wrapcheck
				}

				return archiveOpeners(sr.File,
					func(f *sevenzip.File) string { return f.Name },
					func(f *sevenzip.File) func() (io.ReadCloser, error) { return f.Open }), sr, nil
			})
		}

		return nil
	})
	require.NoError(t, err)
}

type result struct {
	in, mid, out string
	state        n3dscrypt.State
}

// convertTwice streams o to the other form and back again, encrypting with
// method, or the method in the header if nil.
func convertTwice(t *testing.T, k *n3dscrypt.Keys, o opener, method *n3dscrypt.Method) result {
	t.Helper()

	rc, err := o.open()
	require.NoError(t, err)

	defer func() {
		_ = rc.Close()
	}()

	in, mid, out := sha1.New(), sha1.New(), sha1.New() //nolint:gosec

	br := bufio.NewReaderSize(io.TeeReader(rc, in), peekSize)

	prefix, err := br.Peek(peekSize)
	if err != nil && !errors.Is(err, io.EOF) {
		require.NoError(t, err)
	}

	probe, err := n3dscrypt.NewDecryptReader(bytes.NewReader(prefix), k)
	require.NoError(t, err)

	state := probe.State()

	var opts []n3dscrypt.Option
	if method != nil {
		opts = append(opts, n3dscrypt.WithMethod(*method))
	}

	decrypt := func(r io.Reader) (*n3dscrypt.Reader, error) { return n3dscrypt.NewDecryptReader(r, k) }
	encrypt := func(r io.Reader) (*n3dscrypt.Reader, error) { return n3dscrypt.NewEncryptReader(r, k, opts...) }

	there, back := decrypt, encrypt
	if state == n3dscrypt.Decrypted {
		there, back = encrypt, decrypt
	}

	r1, err := there(br)
	if errors.Is(err, n3dscrypt.ErrMissingKey) {
		t.Skipf("%s: %v", o.name, err)
	}

	require.NoError(t, err)

	r2, err := back(io.TeeReader(r1, mid))
	require.NoError(t, err)

	_, err = io.Copy(out, r2)
	require.NoError(t, err)

	return result{
		in:    hex.EncodeToString(in.Sum(nil)),
		mid:   hex.EncodeToString(mid.Sum(nil)),
		out:   hex.EncodeToString(out.Sum(nil)),
		state: state,
	}
}

// TestNoIntro converts every ROM it can find in both directions and checks
// the results against the No-Intro encrypted and decrypted datfiles. ROMs
// can be from either set, or a mixture of both. Something like the following
// is needed:
//
//	N3DSCRYPT_BOOT9=boot9.bin \
//	N3DSCRYPT_KEYS=aes_keys.txt \
//	N3DSCRYPT_ENCRYPTED_DAT="Nintendo - Nintendo 3DS (Encrypted) (...).dat" \
//	N3DSCRYPT_DECRYPTED_DAT="Nintendo - Nintendo 3DS (Decrypted) (...).dat" \
//	N3DSCRYPT_ROMS=/path/to/roms \
//	go test -run TestNoIntro -timeout 0 .
//
// N3DSCRYPT_KEYS is only needed for games that use the 7.x or New 3DS keys.
// Use encrypted and decrypted datfiles of the same, or a similar, version.
func TestNoIntro(t *testing.T) {
	t.Parallel()

	if testing.Short() {
		t.Skip()
	}

	encrypted := loadDAT(t, getenv(t, envEncryptedDAT))
	decrypted := loadDAT(t, getenv(t, envDecryptedDAT))

	if encrypted.version != decrypted.version {
		t.Logf("WARNING: encrypted datfile is version %s but decrypted datfile is version %s, "+
			"use versions as close as possible", encrypted.version, decrypted.version)
	}

	keys := loadKeys(t, encrypted)
	dir := getenv(t, envROMs)

	walkROMs(t, dir, func(path string, open func() ([]opener, io.Closer, error)) {
		rel, _ := filepath.Rel(dir, path)

		t.Run(rel, func(t *testing.T) {
			t.Parallel()

			openers, c, err := open()
			require.NoError(t, err)

			defer func() {
				_ = c.Close()
			}()

			for _, o := range openers {
				testROM(t, keys, encrypted, decrypted, o)
			}
		})
	})
}

func testROM(t *testing.T, k *n3dscrypt.Keys, encrypted, decrypted set, o opener) {
	t.Helper()

	res := convertTwice(t, k, o, nil)

	from, to := encrypted, decrypted
	if _, ok := encrypted.key[res.in]; !ok {
		from, to = decrypted, encrypted
	}

	key, ok := from.key[res.in]
	if !ok {
		t.Logf("%s: %s not in either datfile, skipping", o.name, res.in)

		return
	}

	name := from.display[key]

	expected, ok := to.sha1[key]
	if !ok {
		t.Logf("%s: %s only in one datfile, skipping", o.name, name)

		return
	}

	if res.mid != expected || res.out != res.in {
		// The method is lost when decrypting, so see if another one
		// gets the expected results.
		for _, m := range methods {
			if r := convertTwice(t, k, o, &m); r.mid == expected || r.out == res.in {
				t.Logf("%s: encrypting with the %s method gives converted %v, round trip %v",
					name, m, r.mid == expected, r.out == res.in)
			}
		}
	}

	assert.Equal(t, expected, res.mid, "%s: converted %s ROM does not match datfile", name, res.state)
	assert.Equal(t, res.in, res.out, "%s: converting %s ROM back again did not round trip", name, res.state)
}

// isROM reports whether name looks like a ROM rather than, say, a text file
// in the same archive.
func isROM(name string) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".3ds", ".cci", ".cxi":
		return true
	default:
		return false
	}
}

// tempCopy copies the ROM to a temporary file, as building a CIA needs to
// read it twice.
func tempCopy(t *testing.T, o opener) *os.File {
	t.Helper()

	rc, err := o.open()
	require.NoError(t, err)

	defer func() {
		_ = rc.Close()
	}()

	f, err := os.CreateTemp(t.TempDir(), "rom")
	require.NoError(t, err)

	t.Cleanup(func() {
		_ = f.Close()
	})

	_, err = io.Copy(f, rc)
	require.NoError(t, err)

	return f
}

func size(t *testing.T, f *os.File) int64 {
	t.Helper()

	fi, err := f.Stat()
	require.NoError(t, err)

	return fi.Size()
}

// TestCIA builds a CIA from every ROM it can find and checks it against the
// ROM. Something like the following is needed:
//
//	N3DSCRYPT_BOOT9=boot9.bin \
//	N3DSCRYPT_KEYS=aes_keys.txt \
//	N3DSCRYPT_CERTS=certs.db \
//	N3DSCRYPT_ROMS=/path/to/roms \
//	go test -run TestCIA -timeout 0 .
//
// Building a CIA needs only the boot ROM, but checking it decrypts the
// game, so N3DSCRYPT_KEYS is needed for games that use the 7.x or New 3DS
// keys. Each ROM is copied to a temporary file first.
func TestCIA(t *testing.T) {
	t.Parallel()

	if testing.Short() {
		t.Skip()
	}

	f, err := os.Open(getenv(t, envCerts))
	require.NoError(t, err)

	defer func() {
		_ = f.Close()
	}()

	certs, err := n3dscrypt.ReadCertsDB(f)
	require.NoError(t, err)

	keys := loadKeys(t, set{})
	dir := getenv(t, envROMs)

	// One ROM at a time, to limit the space taken by temporary files.
	walkROMs(t, dir, func(path string, open func() ([]opener, io.Closer, error)) {
		rel, _ := filepath.Rel(dir, path)

		t.Run(rel, func(t *testing.T) {
			openers, c, err := open()
			require.NoError(t, err)

			defer func() {
				_ = c.Close()
			}()

			for _, o := range openers {
				if isROM(o.name) {
					testCIA(t, keys, certs, o)
				}
			}
		})
	})
}

func testCIA(t *testing.T, k *n3dscrypt.Keys, certs *n3dscrypt.Certs, o opener) {
	t.Helper()

	rom := tempCopy(t, o)

	cia, err := os.CreateTemp(t.TempDir(), "cia")
	require.NoError(t, err)

	defer func() {
		_ = cia.Close()
	}()

	w := bufio.NewWriterSize(cia, peekSize)
	require.NoError(t, n3dscrypt.WriteCIA(w, rom, size(t, rom), certs, k), o.name)
	require.NoError(t, w.Flush())

	err = n3dscrypt.CheckCIA(cia, size(t, cia), rom, size(t, rom), k)
	if errors.Is(err, n3dscrypt.ErrMissingKey) {
		t.Skipf("%s: %v", o.name, err)
	}

	require.NoError(t, err, o.name)
	t.Logf("%s: CIA is %d bytes", o.name, size(t, cia))
}

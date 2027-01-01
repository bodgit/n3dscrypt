# n3dscrypt

[![Go Reference](https://pkg.go.dev/badge/github.com/bodgit/n3dscrypt.svg)](https://pkg.go.dev/github.com/bodgit/n3dscrypt)

A Golang library for converting Nintendo 3DS ROM images between the encrypted
and decrypted forms catalogued by the No-Intro
`Nintendo - Nintendo 3DS (Encrypted)` and `(Decrypted)` datfiles, and for
building CIA files from them to install on a console.

The package is named `n3dscrypt`, as a Go package name can't start with a
digit.

A cartridge image is an NCSD container of NCCH partitions, whose extended
header, ExeFS and RomFS are encrypted with AES-128-CTR. Every byte is
converted independently, so images are streamed through an `io.Reader`, for
example straight out of a ZIP archive, without buffering them. The SHA-256
hashes stored in each partition are checked as the image streams past, so a
wrong key is reported as an error rather than producing a bad image.

No keys are included:

* The KeyX for keyslot 0x2C, used by every encrypted partition, comes from
  an ARM9 boot ROM dump, `boot9.bin`.
* Games using the 7.x or New 3DS encryption methods also need the KeyX for
  keyslot 0x25, 0x18 or 0x1B, which can be loaded from an `aes_keys.txt`
  file.

```go
import (
	"io"

	n3dscrypt "github.com/bodgit/n3dscrypt"
)

func decrypt(boot9 []byte, in io.Reader, out io.Writer) error {
	keys := n3dscrypt.NewKeys()
	if err := keys.LoadBoot9(boot9); err != nil {
		return err
	}

	r, err := n3dscrypt.NewDecryptReader(in, keys)
	if err != nil {
		return err
	}

	_, err = io.Copy(out, r)

	return err
}
```

Decrypting a partition clears the encryption method recorded in its header,
as in the No-Intro decrypted set. A cartridge image keeps a copy of its first
partition's header as it was when encrypted, so encrypting restores the method
from there. `WithMethod` overrides it.

## CIA files

`WriteCIA` builds a CIA from a cartridge image or an executable NCCH
partition, for installing with a homebrew title manager such as FBI. It holds
the game, its manual and its Download Play child, but not the cartridge's
system update partitions. The partitions are copied as they are, encrypted or
decrypted, except that the game's extended header is marked as an SD card
title and its hash updated, as [3dsconv](https://github.com/ihaveamac/3dsconv)
does. That needs only the boot ROM, and no keys at all for a decrypted image.

A CIA carries the certificates that signed its ticket and title metadata.
They are the same on every console and can be read from a console's
`/dbs/certs.db` with `ReadCertsDB`, or from an existing CIA's certificate
chain with `ParseCertChain`. The ticket and title metadata are not signed, so
the console needs its signature checks patched out to install the CIA, as
custom firmware such as Luma3DS does.

`WriteCIA` reads the image twice, once to hash it, so it takes an
`io.ReaderAt`:

```go
func cia(certsDB io.Reader, rom *os.File, out io.Writer, keys *n3dscrypt.Keys) error {
	certs, err := n3dscrypt.ReadCertsDB(certsDB)
	if err != nil {
		return err
	}

	fi, err := rom.Stat()
	if err != nil {
		return err
	}

	return n3dscrypt.WriteCIA(out, rom, fi.Size(), certs, keys)
}
```

## Testing

The unit tests use synthetic images and random keys. `TestNoIntro` converts
real ROMs in both directions and checks them against the No-Intro datfiles:

```
N3DSCRYPT_BOOT9=boot9.bin \
N3DSCRYPT_KEYS=aes_keys.txt \
N3DSCRYPT_ENCRYPTED_DAT="Nintendo - Nintendo 3DS (Encrypted) (...).dat" \
N3DSCRYPT_DECRYPTED_DAT="Nintendo - Nintendo 3DS (Decrypted) (...).dat" \
N3DSCRYPT_ROMS=/path/to/roms \
go test -run TestNoIntro -timeout 0 .
```

`N3DSCRYPT_KEYS` is optional. Use encrypted and decrypted datfiles of the
same, or a similar, version.

`TestCIA` builds a CIA from each ROM and checks it against the ROM, using
copies of the ROMs in temporary files:

```
N3DSCRYPT_BOOT9=boot9.bin \
N3DSCRYPT_KEYS=aes_keys.txt \
N3DSCRYPT_CERTS=certs.db \
N3DSCRYPT_ROMS=/path/to/roms \
go test -run TestCIA -timeout 0 .
```

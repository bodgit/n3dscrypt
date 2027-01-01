// Package n3dscrypt converts Nintendo 3DS ROM images between the encrypted
// and decrypted forms catalogued by the No-Intro "Nintendo - Nintendo 3DS
// (Encrypted)" and "(Decrypted)" datfiles, and builds CIA files from them
// with WriteCIA.
//
// A cartridge image is an NCSD container holding up to eight NCCH
// partitions. In each partition the extended header, ExeFS and RomFS are
// encrypted with AES-128-CTR; the headers, logo and plain regions are not.
// Every byte is converted independently of the others, so images are
// converted as they are streamed through an io.Reader, for example straight
// out of a ZIP archive, without buffering the whole image.
//
// Each partition uses two keys. Both are derived from a KeyX, held by the
// console, and a KeyY taken from the partition's own header. The primary key
// always uses the KeyX in keyslot 0x2C, which comes from the ARM9 boot ROM.
// The secondary key, which encrypts the RomFS and the ExeFS .code file,
// depends on the partition's encryption Method and may need a KeyX from
// keyslot 0x25, 0x18 or 0x1B. Those are not in the boot ROM and can be
// loaded from an aes_keys.txt file instead. No keys are included.
//
// Decrypting a partition sets its NoCrypto flag and clears the recorded
// encryption method, matching the No-Intro decrypted set. A cartridge image
// also keeps a copy of its first partition's header as it was when
// encrypted, which decrypting leaves alone, so encrypting the first
// partition restores its method and flags from that copy. Other partitions,
// and single NCCH partitions, use the method in their own header. WithMethod
// overrides both.
//
// A CIA carries the certificate chain that signed its ticket and title
// metadata. The certificates are the same on every retail console, and
// ReadCertsDB reads them from a console's certs.db file. None are included.
package n3dscrypt

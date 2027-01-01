// Command n3dscrypt converts Nintendo 3DS ROMs between their encrypted and
// decrypted forms, and builds CIA files from them.
package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/bodgit/n3dscrypt"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

const envPrefix = "N3DSCRYPT"

var (
	version = "dev"
	commit  = "none"    //nolint:gochecknoglobals
	date    = "unknown" //nolint:gochecknoglobals
)

var (
	errNoCerts  = errors.New("no certificates given, use --certs or set " + envPrefix + "_CERTS")
	errMethod   = errors.New("unknown method, use original, 7x, new93 or new96")
	errTooLarge = errors.New("file is too large")
	errKeyHint  = errors.New("give the ARM9 boot ROM with --boot9, " +
		"and for 7.x and New 3DS titles an aes_keys.txt with --keys")
)

// maxCertsSize is more than enough for a certs.db or certificate chain.
const maxCertsSize = 1 << 20

// bindFlags makes every flag of cmd settable from the environment as
// N3DSCRYPT_<FLAG>, e.g. N3DSCRYPT_BOOT9 for --boot9.
func bindFlags(v *viper.Viper, cmd *cobra.Command) error {
	v.SetEnvPrefix(envPrefix)
	v.SetEnvKeyReplacer(strings.NewReplacer("-", "_"))
	v.AutomaticEnv()

	if err := v.BindPFlags(cmd.Flags()); err != nil {
		return fmt.Errorf("binding flags: %w", err)
	}

	return nil
}

func readFile(path, what string, read func(io.Reader) error) error {
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return fmt.Errorf("opening %s: %w", what, err)
	}

	defer func() {
		_ = f.Close()
	}()

	if err := read(f); err != nil {
		return fmt.Errorf("reading %s %s: %w", what, path, err)
	}

	return nil
}

// loadKeys loads the boot ROM and key file given, either or both of which
// may be missing. Only encrypted partitions need keys.
func loadKeys(v *viper.Viper) (*n3dscrypt.Keys, error) {
	k := n3dscrypt.NewKeys()

	if path := v.GetString("boot9"); path != "" {
		if err := readFile(path, "boot ROM", k.ReadBoot9); err != nil {
			return nil, err
		}
	}

	if path := v.GetString("keys"); path != "" {
		if err := readFile(path, "key file", k.ReadKeyFile); err != nil {
			return nil, err
		}
	}

	return k, nil
}

// keyHint adds advice on which keys to give to an error caused by one being
// missing.
func keyHint(err error) error {
	if errors.Is(err, n3dscrypt.ErrMissingKey) {
		return fmt.Errorf("%w; %w", err, errKeyHint)
	}

	return err
}

// loadCerts reads either a console's certs.db or a certificate chain, such
// as one copied from an existing CIA.
func loadCerts(v *viper.Viper) (*n3dscrypt.Certs, error) {
	path := v.GetString("certs")
	if path == "" {
		return nil, errNoCerts
	}

	var certs *n3dscrypt.Certs

	err := readFile(path, "certificates", func(r io.Reader) error {
		b, err := io.ReadAll(io.LimitReader(r, maxCertsSize+1))
		if err != nil {
			return err //nolint:wrapcheck
		}

		if len(b) > maxCertsSize {
			return errTooLarge
		}

		// A certs.db is a DIFF container.
		if len(b) >= 0x104 && bytes.Equal(b[0x100:0x104], []byte("DIFF")) {
			certs, err = n3dscrypt.ReadCertsDB(bytes.NewReader(b))
		} else {
			certs, err = n3dscrypt.ParseCertChain(b)
		}

		return err //nolint:wrapcheck
	})

	return certs, err
}

// parseMethod parses the --method flag; ok is false if none was given.
func parseMethod(s string) (n3dscrypt.Method, bool, error) {
	switch strings.ToLower(s) {
	case "":
		return 0, false, nil
	case "original":
		return n3dscrypt.MethodOriginal, true, nil
	case "7x", "7.x":
		return n3dscrypt.Method7x, true, nil
	case "new93":
		return n3dscrypt.MethodNew93, true, nil
	case "new96":
		return n3dscrypt.MethodNew96, true, nil
	default:
		return 0, false, fmt.Errorf("%w: %q", errMethod, s)
	}
}

func newConvertCommand(v *viper.Viper, decrypt bool) *cobra.Command {
	verb, other := "encrypt", "decrypted"
	if decrypt {
		verb, other = "decrypt", "encrypted"
	}

	cmd := &cobra.Command{
		Use:   verb + " SOURCE TARGET",
		Short: strings.ToUpper(verb[:1]) + verb[1:] + " a ROM",
		Long: "Convert an " + other + " ROM to its " + verb + "ed form.\n\n" +
			"SOURCE can be a cartridge image (.3ds or .cci), a single partition (.cxi or\n" +
			".cfa), a ZIP or 7-Zip archive containing one ROM, or - for stdin. TARGET can\n" +
			"be - for stdout. Every hash in each partition is checked as it is converted.\n\n" +
			"Partitions already " + verb + "ed are copied unchanged, and a ROM that is already\n" +
			verb + "ed, or isn't a 3DS ROM, is copied unchanged with a warning.",
		Example: "  n3dscrypt " + verb + " -b boot9.bin -k aes_keys.txt game.zip game.3ds",
		Args:    cobra.ExactArgs(2), //nolint:mnd
		RunE: func(cmd *cobra.Command, args []string) error {
			k, err := loadKeys(v)
			if err != nil {
				return err
			}

			c := conversion{decrypt: decrypt, keys: k}

			if !decrypt {
				m, ok, err := parseMethod(v.GetString("method"))
				if err != nil {
					return err
				}

				if ok {
					c.opts = append(c.opts, n3dscrypt.WithMethod(m))
				}
			}

			state, err := c.convertFile(args[0], args[1], cmd.OutOrStdout())
			if err != nil {
				return keyHint(err)
			}

			warn(cmd, args[0], c.warning(state))

			return nil
		},
	}

	if !decrypt {
		cmd.Flags().StringP("method", "m", "",
			"encryption method for every partition: original, 7x, new93 or new96\n"+
				"(default: the method the ROM was originally encrypted with)")
	}

	return cmd
}

func warn(cmd *cobra.Command, name, msg string) {
	if msg != "" {
		cmd.PrintErrf("warning: %s: %s\n", name, msg)
	}
}

func newInfoCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "info SOURCE...",
		Short: "Show whether ROMs are encrypted or decrypted",
		Long: "Show whether each ROM is encrypted or decrypted, how it is or will be\n" +
			"encrypted, and its title ID and product code, all judged by its first\n" +
			"partition. No keys are needed. SOURCE can be a ROM, a ZIP or 7-Zip archive,\n" +
			"in which case every ROM in it is shown, or - for stdin.",
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return info(args, cmd.OutOrStdout())
		},
	}
}

func newCIACommand(v *viper.Viper) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "cia SOURCE TARGET",
		Short: "Build a CIA from a ROM",
		Long: "Build a CIA from a ROM, for installing with a homebrew title manager. The CIA\n" +
			"holds the game, its manual and its Download Play child, encrypted or\n" +
			"decrypted as they are in the ROM unless --decrypt is given.\n\n" +
			"The CIA carries the certificates from a console's certs.db, or from a\n" +
			"certificate chain file, given with --certs. Its ticket and title metadata\n" +
			"are not signed, so the console needs signature checks patched out to\n" +
			"install it.\n\n" +
			"SOURCE can be a cartridge image (.3ds or .cci), a game partition (.cxi), a ZIP\n" +
			"or 7-Zip archive containing one ROM, or - for stdin. TARGET can be - for\n" +
			"stdout. The ROM is read twice, so an archive, stdin or --decrypt needs a\n" +
			"temporary copy of the ROM, made in $TMPDIR.\n\n" +
			"An encrypted ROM needs the ARM9 boot ROM, even without --decrypt.",
		Example: "  n3dscrypt cia -b boot9.bin -c certs.db game.3ds game.cia\n" +
			"  n3dscrypt cia -b boot9.bin -k aes_keys.txt -c certs.db --decrypt game.zip game.cia",
		Args: cobra.ExactArgs(2), //nolint:mnd
		RunE: func(cmd *cobra.Command, args []string) error {
			certs, err := loadCerts(v)
			if err != nil {
				return err
			}

			k, err := loadKeys(v)
			if err != nil {
				return err
			}

			c := ciaBuild{certs: certs, keys: k, decrypt: v.GetBool("decrypt")}

			return keyHint(c.build(args[0], args[1], cmd.OutOrStdout()))
		},
	}

	cmd.Flags().StringP("certs", "c", "",
		"certs.db or certificate chain file, can also be set with "+envPrefix+"_CERTS")
	cmd.Flags().BoolP("decrypt", "d", false, "decrypt the ROM first")

	return cmd
}

func newRootCommand() *cobra.Command {
	v := viper.New()

	cmd := &cobra.Command{
		Use:     "n3dscrypt",
		Short:   "Convert Nintendo 3DS ROMs between encrypted and decrypted forms, and build CIAs",
		Version: fmt.Sprintf("%s, commit %s, built at %s", version, commit, date),
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			return bindFlags(v, cmd)
		},
		SilenceUsage: true,
	}

	cmd.PersistentFlags().StringP("boot9", "b", "",
		"ARM9 boot ROM, full or protected half, can also be set with "+envPrefix+"_BOOT9")
	cmd.PersistentFlags().StringP("keys", "k", "",
		"aes_keys.txt with the keys for 7.x and New 3DS titles, can also be set with "+envPrefix+"_KEYS")

	cmd.AddCommand(newConvertCommand(v, true), newConvertCommand(v, false), newInfoCommand(), newCIACommand(v))

	return cmd
}

func main() {
	if err := newRootCommand().Execute(); err != nil {
		os.Exit(1)
	}
}

//go:build with_tailcat

package main

import (
	"crypto/rand"
	"os"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/protocol/tailcat"

	"github.com/spf13/cobra"
)

func init() {
	commandGenerate.AddCommand(commandGenerateTailcatKeyPair)
}

var commandGenerateTailcatKeyPair = &cobra.Command{
	Use:   "tailcat-keypair",
	Short: "Generate Tailcat key pair",
	Args:  cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		err := generateTailcatKey()
		if err != nil {
			log.Fatal(err)
		}
	},
}

func generateTailcatKey() error {
	privateKey := tailcat.NewTailcatPrivateKey()
	var presharedKey [32]byte
	_, err := rand.Read(presharedKey[:])
	if err != nil {
		return err
	}
	os.Stdout.WriteString("PrivateKey: " + tailcat.EncodeTailcatKey(privateKey) + "\n")
	os.Stdout.WriteString("PublicKey: " + tailcat.EncodeTailcatKey(tailcat.TailcatPublicKey(privateKey)) + "\n")
	os.Stdout.WriteString("DiscoKey: " + tailcat.EncodeTailcatKey(tailcat.TailcatPublicKey(tailcat.TailcatDiscoPrivateKey(privateKey))) + "\n")
	os.Stdout.WriteString("PreSharedKey: " + tailcat.EncodeTailcatKey(presharedKey) + "\n")
	os.Stdout.WriteString("Address: " + tailcat.TailcatAddress(tailcat.TailcatPublicKey(privateKey)).String() + "\n")
	return nil
}

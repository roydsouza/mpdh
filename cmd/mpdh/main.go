package main

import (
	"fmt"
	"os"

	"github.com/roydsouza/mpdh/internal/mpdh"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Println("Usage: mpdh <verb> [arguments]")
		os.Exit(1)
	}

	verb := os.Args[1]
	args := os.Args[2:]

	switch verb {
	case "generate":
		if len(args) != 3 {
			fmt.Println("Usage: mpdh generate <pubkey_file> <chuck_share_file> <alice_share_file>")
			os.Exit(1)
		}
		if err := mpdh.Generate(args[0], args[1], args[2]); err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
	case "send":
		if len(args) != 2 {
			fmt.Println("Usage: mpdh send <pubkey_input_file> <ephemeral_pubkey_output_file>")
			os.Exit(1)
		}
		if err := mpdh.Send(args[0], args[1]); err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
	case "recover":
		if len(args) != 4 {
			fmt.Println("Usage: mpdh recover <ephemeral_pubkey_input_file> <chuck_share_file> <alice_share_file> <output_secret_file>")
			os.Exit(1)
		}
		if err := mpdh.RecoverSecret(args[0], args[1], args[2], args[3]); err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
	default:
		fmt.Printf("Unknown verb: %s\n", verb)
		os.Exit(1)
	}
}

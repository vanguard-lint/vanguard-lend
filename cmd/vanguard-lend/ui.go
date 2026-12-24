package main

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"

	"github.com/spf13/cobra"
)

func uiCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "ui",
		Short: "open the web page of the server",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := unlocked(cmd)
			if err != nil {
				return err
			}
			page, err := c.Page(cmd.Context())
			if err != nil {
				return err
			}
			cmd.Println(page)
			if err := openBrowser(page); err != nil {
				fmt.Fprintf(os.Stderr, "vanguard lend: open the address above in a browser: %v\n", err)
			}
			return nil
		},
	}
}

func openBrowser(address string) error {
	name, args := "xdg-open", []string{address}
	switch runtime.GOOS {
	case "windows":
		name, args = "rundll32", []string{"url.dll,FileProtocolHandler", address}
	case "darwin":
		name = "open"
	}
	child := exec.Command(name, args...)
	if err := child.Start(); err != nil {
		return err
	}
	return child.Process.Release()
}

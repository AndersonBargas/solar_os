package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
)

func cmdClean(_ context.Context, args []string) error {
	fs := flag.NewFlagSet("solar clean", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	force := fs.Bool("force", false, "actually remove the directories")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	paths := fs.Args()
	if len(paths) == 0 {
		paths = []string{"dist", "artifact", "artifacts"}
	}
	for _, path := range paths {
		info, err := os.Stat(path)
		if os.IsNotExist(err) {
			fmt.Printf("skip    %s (missing)\n", path)
			continue
		}
		if err != nil {
			return err
		}
		if !info.IsDir() {
			return fmt.Errorf("%s is not a directory", path)
		}
		if !*force {
			fmt.Printf("would remove %s\n", path)
			continue
		}
		if err := os.RemoveAll(path); err != nil {
			return fmt.Errorf("remove %s: %w", path, err)
		}
		fmt.Printf("removed %s\n", path)
	}
	if !*force {
		fmt.Println("dry run; use --force to remove")
	}
	return nil
}

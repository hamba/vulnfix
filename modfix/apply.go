// Package modfix upgrades vulnerable Go module dependencies to their
// minimum fixed versions using the go toolchain.
package modfix

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/hamba/vulnfix/govulncheck"
)

// Apply upgrades the modules in fixes to their fixed versions in dir.
// fixes maps module path to the minimum fixed version.
func Apply(ctx context.Context, dir string, fixes map[string]string) error {
	for mod, ver := range fixes {
		arg := moduleArg(mod, ver)
		if err := runIn(ctx, dir, "go", "get", arg); err != nil {
			return fmt.Errorf("go get %s: %w", arg, err)
		}
	}

	if err := runIn(ctx, dir, "go", "mod", "tidy"); err != nil {
		return fmt.Errorf("go mod tidy: %w", err)
	}
	return nil
}

func moduleArg(mod, ver string) string {
	switch mod {
	case govulncheck.GoStdModulePath:
		// ver is "go1.22.3"; "go get go@1.22.3" updates the go directive in go.mod.
		return "go@" + strings.TrimPrefix(ver, "v")
	case govulncheck.GoToolchainPath:
		// ver is "go1.23.0"; "go get toolchain@go1.23.0" updates the toolchain directive.
		return "toolchain@go" + strings.TrimPrefix(ver, "v")
	default:
		return mod + "@" + ver
	}
}

func runIn(ctx context.Context, dir, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

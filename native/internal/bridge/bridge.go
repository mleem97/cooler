// SPDX-License-Identifier: Apache-2.0
// Package bridge calls Cooler's existing Python maintenance CLI through argv
// arrays. No shell is ever used; root credentials and tokens are never parsed.
package bridge

import (
    "bytes"
    "context"
    "errors"
    "fmt"
    "os"
    "os/exec"
    "path/filepath"
    "regexp"
    "time"
)

const maxOutput = 1024 * 1024

var argPattern = regexp.MustCompile(`^[[:print:]]*// SPDX-License-Identifier: Apache-2.0
// Package bridge calls Cooler's existing Python maintenance CLI through argv
// arrays. No shell is ever used; root credentials and tokens are never parsed.
package bridge

import (
    "bytes"
    "context"
    "errors"
    "fmt"
    "os"
    "os/exec"
    "path/filepath"
    "regexp"
    "time"
)

const maxOutput = 1024 * 1024

)

type Command struct {
    Python string
    Launcher string
    Timeout time.Duration
}

func FromEnvironment() Command {
    python := os.Getenv("COOLER_PYTHON")
    if python == "" { python = "python3" }
    return Command{
        Python: python,
        Launcher: os.Getenv("COOLER_LAUNCHER"),
        Timeout: 45 * time.Second,
    }
}

func (c Command) Call(ctx context.Context, args ...string) ([]byte, error) {
    if len(args) == 0 { return nil, errors.New("empty Cooler CLI command") }
    for _, v := range args {
        if len(v) > 1024 || !argPattern.MatchString(v) || bytes.ContainsRune([]byte(v), 0) {
            return nil, errors.New("unsafe Cooler CLI argument")
        }
    }
    if c.Timeout <= 0 { c.Timeout = 45 * time.Second }
    ctx, cancel := context.WithTimeout(ctx, c.Timeout)
    defer cancel()
    argv := args
    binary := "cooler"
    if c.Launcher != "" {
        if !filepath.IsAbs(c.Launcher) {
            return nil, errors.New("COOLER_LAUNCHER must be absolute")
        }
        binary = c.Python
        argv = append([]string{c.Launcher}, args...)
    }
    cmd := exec.CommandContext(ctx, binary, argv...)
    // No shell, no interpolation, no logging raw subprocess arguments.
    raw, err := cmd.CombinedOutput()
    if len(raw) > maxOutput {
        return nil, errors.New("Cooler CLI output exceeds safety limit")
    }
    if err != nil {
        if ctx.Err() != nil {
            return nil, errors.New("Cooler CLI request timed out; remote changes may have completed, inspect before retry")
        }
        // Avoid exposing accidental secret-bearing stderr; diagnostics are
        // surfaced in the maintenance CLI and this layer stays generic.
        return nil, fmt.Errorf("Cooler CLI operation failed (%v). Run read-only diagnostics in Cooler", err)
    }
    return raw, nil
}

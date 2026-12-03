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
    "strings"
    "time"
)

const maxOutput = 1024 * 1024

var argPattern = regexp.MustCompile("^[[:print:]]*$")
var credentialPattern = regexp.MustCompile(`(?i)(bearer\s+\S+|(?:token|secret|password|api[_-]?key)\s*[:=]\s*\S+)`)
var ansiPattern = regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]`)

func sanitizedDiagnostic(raw []byte) string {
    value := string(raw)
    if len(value)>1300 { value=value[len(value)-1300:] }
    value=ansiPattern.ReplaceAllString(value, "")
    value=credentialPattern.ReplaceAllString(value, "[credential redacted]")
    value=strings.Map(func(r rune) rune {
        if r=='\n' || r=='\t' || r>=32 { return r }
        return -1
    },value)
    return strings.TrimSpace(value)
}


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
        diagnostic := sanitizedDiagnostic(raw)
        if diagnostic == "" { diagnostic="No diagnostic output. Inspect Cooler status." }
        return nil, fmt.Errorf("Cooler CLI operation failed (%v): %s", err, diagnostic)
    }
    return raw, nil
}

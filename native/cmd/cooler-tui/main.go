// SPDX-License-Identifier: Apache-2.0
package main

import (
    "fmt"
    "os"

    tea "charm.land/bubbletea/v2"
    "github.com/mleem97/cooler/native/internal/app"
    "github.com/mleem97/cooler/native/internal/bridge"
)

var version = "dev"

func main() {
    if len(os.Args) > 1 && os.Args[1] == "--version" {
        fmt.Println("cooler-tui " + version)
        return
    }
    program := tea.NewProgram(app.New(bridge.FromEnvironment()))
    if _, err := program.Run(); err != nil {
        fmt.Fprintln(os.Stderr, "Cooler native TUI:", err)
        os.Exit(1)
    }
}

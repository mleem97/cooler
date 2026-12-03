// SPDX-License-Identifier: Apache-2.0
package main

import (
    "fmt"
    "os"

    tea "charm.land/bubbletea/v2"
    "github.com/mleem97/cooler/native/internal/app"
    "github.com/mleem97/cooler/native/internal/bridge"
)

func main() {
    program := tea.NewProgram(app.New(bridge.FromEnvironment()))
    if _, err := program.Run(); err != nil {
        fmt.Fprintln(os.Stderr, "Cooler native TUI:", err)
        os.Exit(1)
    }
}

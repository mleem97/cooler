package bridge

import (
    "context"
    "testing"
)

func TestNoShellOrControlArguments(t *testing.T) {
    b := Command{Launcher: "/invalid/no-launcher"}
    for _, args := range [][]string{{}, {"stack", "overview", "newline\ninjection"}, {"stack", "overview", "x\x00y"}} {
        if _, err := b.Call(context.Background(), args...); err == nil {
            t.Fatalf("unexpectedly accepted %q", args)
        }
    }
}

func TestRefusesRelativeExecutable(t *testing.T) {
    b := Command{Launcher: "../../tmp/untrusted"}
    if _, err := b.Call(context.Background(), "version"); err == nil {
        t.Fatal("relative launcher accepted")
    }
}

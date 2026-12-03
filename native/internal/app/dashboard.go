// SPDX-License-Identifier: Apache-2.0
package app

import (
    "fmt"
    "strings"
)

// dashboardLines renders a status-first landing view. It only uses the
// sanitized, read-only snapshot and host metrics already collected by Cooler.
func (m Model) dashboardLines(width, height int) []string {
    inner := max(24, min(width-4, 104))
    narrow := inner < 74
    summary := m.snapshot.Summary
    if summary == nil { summary=map[string]int{} }

    lines := []string{
        "",
        color("  COMMAND CENTER", "1;36")+"   "+color("LOCAL · READ ONLY","0;90"),
        "  "+truncate("Host monitoring / modular Coolify services / guarded maintenance",inner),
        "",
    }
    installed := summary["existing"]
    blocked := summary["blocked"]
    toInstall := summary["ready_to_install"]
    review := summary["review"]
    total := summary["total"]

    health := "INVENTORY PENDING"
    statusColor := "1;33"
    if total > 0 {
        health, statusColor="INVENTORY AVAILABLE","1;32"
        if len(m.snapshot.Errors)>0 { health,statusColor="PARTIAL INVENTORY","1;33" }
    }
    lines=append(lines, "  "+color("● "+health,statusColor)+
        fmt.Sprintf("    %d services tracked    %d require attention",total,blocked+review),"")

    metrics := []string{
        "  "+dashboardMeter("CPU",m.metric("cpu"),max(10,min(24,inner/3))),
        "  "+dashboardMeter("RAM",m.metric("memory"),max(10,min(24,inner/3))),
        "  "+dashboardMeter("DISK",m.metric("disk"),max(10,min(24,inner/3))),
    }
    lines=append(lines,color("  HOST TELEMETRY","1;36"))
    lines=append(lines,metrics...)
    if len(m.cpuHistory)>0 && inner>=62 {
        lines=append(lines,"  CPU HISTORY   "+historyGraph(m.cpuHistory,min(46,inner-19)))
    }
    lines=append(lines,"",color("  STACK HEALTH","1;36"))
    if narrow {
        lines=append(lines,
            fmt.Sprintf("  %-12s %3d     %-12s %3d","Installed",installed,"Ready",toInstall),
            fmt.Sprintf("  %-12s %3d     %-12s %3d","Review",review,"Blocked",blocked))
    } else {
        lines=append(lines,
            "  "+dashboardStat("INSTALLED",installed,"1;32")+
                "  "+dashboardStat("READY",toInstall,"1;36")+
                "  "+dashboardStat("REVIEW",review,"1;33")+
                "  "+dashboardStat("BLOCKED",blocked,"1;31"))
    }
    lines=append(lines,"",color("  ATTENTION QUEUE","1;36"))
    if total==0 {
        lines=append(lines,"  Inventory not loaded yet. Press R to retry.")
    } else {
        count:=0
        for _, item := range m.snapshot.Items {
            if item.Action!="blocked" && item.Action!="review" && item.Action!="manual" { continue }
            label:=labelState(item)
            lines=append(lines,fmt.Sprintf("  %-9s %-26s %s",
                label,truncate(item.Name,26),
                truncate(item.Explanation,max(12,inner-43))))
            count++
            if count>=3 {break}
        }
        if count==0 { lines=append(lines,"  No blocked or review-required modules reported.") }
        if len(m.snapshot.Errors)>0 {
            lines=append(lines,color("  ! Some sources unavailable; unknown does not mean missing.","1;33"))
        }
    }
    lines=append(lines,"",color("  QUICK ACCESS","1;36"),
        "  [1] Stack catalog      [2] Host metrics      [3] Operations",
        "  [Enter] Manage stack   [R] Refresh inventory   [u] Check updates",
        "",
        color("  Nothing is installed or modified without an approved plan.","0;90"))
    return lines
}

func (m Model) metric(name string) float64 {
    if m.host==nil { return -1 }
    value,ok:=m.host[name].(float64)
    if !ok {return -1}
    return value
}

func dashboardMeter(name string, value float64, width int) string {
    if value<0 {return fmt.Sprintf("%-6s %s",name,"Telemetry unavailable")}
    num:=min(100,max(0,int(value)))
    filled:=num*width/100
    return fmt.Sprintf("%-6s [%s%s] %5.1f%%",name,
        strings.Repeat("█",filled),strings.Repeat("░",width-filled),value)
}

func dashboardStat(label string, value int, tone string) string {
    return color(fmt.Sprintf(" %-10s %3d ",label,value),tone)
}

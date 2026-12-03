// SPDX-License-Identifier: Apache-2.0
// Package app is the native Cooler TUI, separate from privileged maintenance code.
package app

import (
    "context"
    "encoding/json"
    "fmt"
    "os"
    "sort"
    "strings"
    "time"
    "unicode/utf8"

    tea "charm.land/bubbletea/v2"
)

type Backend interface {
    Call(context.Context, ...string) ([]byte, error)
}

type Finding struct {
    ID string
    Level string
    Text string
    Evidence string
}

type Item struct {
    Slug string
    Name string
    Label string
    Category string
    Driver string
    State string
    Action string
    Explanation string
    Note string
    Enabled bool
    Recommendations []Finding
}

type Snapshot struct {
    Schema int
    Configured bool
    ConfigPath string
    Items []Item
    Errors []string
    Summary map[string]int
    Settings map[string]map[string]any
}

type Proposal struct {
    Schema int
    Module string
    Fingerprint string
    Diff string
    Eligible bool
    Warning string
    Results []string
}

type response struct {
    Kind string
    Data []byte
    Err error
}

type Field struct {
    Name string
    Label string
    Value string
}

type Choice struct {
    Label string
    Value string
}

type ChoiceList struct {
    Field string
    Choices []Choice
    Note string
}

type Operation struct {
    Label string
    Args []string
    Confirm string
}

type Model struct {
    backend Backend
    width int
    height int
    screen string
    mode string
    selected int
    selectedOp int
    filter string
    search string
    form []Field
    formIndex int
    formBuffer string
    choices []Choice
    choiceIndex int
    choicesNote string
    input string
    scroll int
    pending string
    pendingArgs []string
    proposal Proposal
    snapshot Snapshot
    host map[string]any
    cpuHistory []float64
    ramHistory []float64
    detail Snapshot
    busy bool
    errorText string
    notice string
    tick int
}

var operations = []Operation{
    {"Systemdiagnose", []string{"doctor"}, ""},
    {"Host-Audit (lesend)", []string{"audit"}, ""},
    {"Sicherheitsbaseline planen", []string{"security", "plan"}, ""},
    {"Nächtliche Wartung planen", []string{"nightly", "plan"}, ""},
    {"Security-Timer anzeigen", []string{"nightly", "timers"}, ""},
    {"Trivy-Scan starten", []string{"nightly", "scan"}, "SCAN"},
    {"Runner-Controller-Status", []string{"actionsrunner", "status"}, ""},
    {"Container-/Host-Statistiken", []string{"metrics", "--json"}, ""},
    {"Backup-Snapshots", []string{"backup", "snapshots"}, ""},
    {"Cooler-Update prüfen", []string{"update", "--check"}, ""},
    {"Cooler-Update diagnostizieren", []string{"update", "--diagnose"}, ""},
    {"Cooler aktualisieren", []string{"update"}, "UPDATE"},
    {"Cooler-Version zurücksetzen", []string{"rollback", "--yes"}, "ROLLBACK"},
}

func New(backend Backend) Model {
    return Model{
        backend: backend, screen: "dashboard", mode: "home",
        notice: "Read-only. Choose an app; inspect, configure, preview, approve.",
    }
}

func (m Model) request(kind string, args ...string) tea.Cmd {
    return func() tea.Msg {
        ctx := context.Background()
        data, err := m.backend.Call(ctx, args...)
        return response{Kind: kind, Data: data, Err: err}
    }
}

func tick() tea.Cmd {
    return tea.Tick(25*time.Second, func(time.Time) tea.Msg { return "refresh" })
}

func (m Model) Init() tea.Cmd {
    return tea.Batch(m.request("overview", "stack", "overview"), m.request("metrics", "metrics", "--json", "--no-docker"), tick())
}

func (m Model) selectedItem() (Item, bool) {
    items := m.visible()
    if len(items) == 0 { return Item{}, false }
    cursor := clamp(m.selected, 0, len(items)-1)
    return items[cursor], true
}

func (m Model) visible() []Item {
    filtered := make([]Item, 0, len(m.snapshot.Items))
    for _, item := range m.snapshot.Items {
        if m.search != "" &&
            !strings.Contains(strings.ToLower(item.Name+" "+item.Label+" "+item.Category), strings.ToLower(m.search)) {
            continue
        }
        if m.filter == "missing" && item.Action != "install" && item.Action != "install-specialized" { continue }
        if m.filter == "review" && item.Action != "review" && item.State != "existing" { continue }
        if m.filter == "blocked" && item.Action != "blocked" && item.Action != "manual" { continue }
        filtered = append(filtered, item)
    }
    sort.SliceStable(filtered, func(i,j int) bool {
        return filtered[i].Category+"|"+filtered[i].Name <
            filtered[j].Category+"|"+filtered[j].Name
    })
    return filtered
}

func (m Model) refresh() tea.Cmd {
    m.busy = true
    return m.request("overview", "stack", "overview")
}

func (m Model) Update(message tea.Msg) (tea.Model, tea.Cmd) {
    switch msg := message.(type) {
    case tea.WindowSizeMsg:
        m.width, m.height = msg.Width, msg.Height
    case string:
        if msg == "refresh" {
            if m.mode == "home" && !m.busy {
                m.busy = true
                return m, tea.Batch(m.request("overview", "stack", "overview"), m.request("metrics", "metrics", "--json", "--no-docker"), tick())
            }
            return m, tick()
        }
    case response:
        m.busy = false
        if msg.Err != nil {
            m.mode = "dialog"
            m.scroll = 0
            m.errorText = "Operation blocked: " + msg.Err.Error()
            m.notice = "Nothing will be retried automatically."
            return m, nil
        }
        switch msg.Kind {
        case "metrics":
            var telemetry struct { Host map[string]any }
            if err := json.Unmarshal(msg.Data, &telemetry); err == nil && telemetry.Host != nil {
                m.host = telemetry.Host
                if cpu, ok := telemetry.Host["cpu"].(float64); ok {
                    m.cpuHistory = append(m.cpuHistory, cpu)
                    if len(m.cpuHistory)>70 { m.cpuHistory=m.cpuHistory[len(m.cpuHistory)-70:] }
                }
                if ram, ok := telemetry.Host["memory"].(float64); ok {
                    m.ramHistory = append(m.ramHistory, ram)
                    if len(m.ramHistory)>70 { m.ramHistory=m.ramHistory[len(m.ramHistory)-70:] }
                }
            }
        case "overview":
            var snap Snapshot
            if err := json.Unmarshal(msg.Data, &snap); err != nil {
                m.errorText, m.mode = "Invalid stack inventory response", "dialog"
                return m, nil
            }
            m.snapshot = snap
            m.selected = clamp(m.selected, 0, max(0, len(m.visible())-1))
            if len(snap.Errors) > 0 {
                m.notice = "Some inventory sources are unavailable; missing apps were NOT assumed."
            } else {
                m.notice = "Inventory ready. 'c' configure, 'p' preview, 'r' review."
            }
        case "detail":
            var detail Snapshot
            if err := json.Unmarshal(msg.Data, &detail); err != nil || len(detail.Items) != 1 {
                m.errorText, m.mode = "Unexpected service details response", "dialog"
                return m, nil
            }
            m.detail = detail
            m.errorText = reviewText(detail.Items[0])
            m.mode = "dialog"
        case "choices":
            var list ChoiceList
            if err := json.Unmarshal(msg.Data, &list); err != nil {
                m.mode, m.errorText = "dialog", "Unable to parse resource choices"
                return m, nil
            }
            if len(list.Choices) == 0 {
                m.notice = "No advertised options. Configure an authorized official Coolify context first."
                m.mode = "form"
            } else {
                m.choices = list.Choices
                m.choicesNote = list.Note
                m.choiceIndex = 0
                m.mode = "picker"
            }
        case "form":
            var detail Snapshot
            if err := json.Unmarshal(msg.Data, &detail); err != nil || len(detail.Items) != 1 {
                m.errorText, m.mode = "Cannot retrieve safe configuration fields", "dialog"
                return m, nil
            }
            m.detail = detail
            m.form = formFields(detail)
            m.formIndex = 0
            m.formBuffer = m.form[0].Value
            m.mode = "form"
            m.notice = "Only non-secret fields. Use Enter/Tab to continue, Esc to cancel."
        case "config-preview":
            var p Proposal
            if err := json.Unmarshal(msg.Data, &p); err != nil || len(p.Fingerprint) != 64 {
                m.mode, m.errorText = "dialog", "Invalid configuration preview"
                return m, nil
            }
            m.proposal = p
            m.scroll = 0
            m.pending = "config-save"
            m.input = ""
            m.mode = "confirm"
        case "install-preview":
            var p Proposal
            if err := json.Unmarshal(msg.Data, &p); err != nil || len(p.Fingerprint) != 64 {
                m.mode, m.errorText = "dialog", "Invalid installation preview"
                return m, nil
            }
            m.proposal = p
            m.scroll = 0
            m.pending = "install"
            m.input = ""
            if !p.Eligible {
                m.mode, m.errorText = "dialog", p.Diff+"\n\nNo approved installable action. Configure or review this module."
            } else {
                m.mode = "confirm"
            }
        case "saved", "installed", "operation":
            if msg.Kind == "operation" {
                m.errorText = string(msg.Data)
            } else {
                var out map[string]any
                if err := json.Unmarshal(msg.Data, &out); err != nil {
                    m.errorText = "Completed but response not readable; inspect current state before retrying."
                } else {
                    m.errorText = string(msg.Data)
                }
            }
            m.mode = "dialog"
            m.pending = ""
            return m, m.request("overview", "stack", "overview")
        }
    case tea.KeyPressMsg:
        return m.handleKey(msg)
    }
    return m, nil
}

func (m Model) handleKey(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
    key := msg.String()
    if key == "ctrl+c" { return m, tea.Quit }
    if m.busy && key != "esc" { return m, nil }

    switch m.mode {
    case "dialog":
        switch key {
        case "esc", "enter", "q":
            m.mode = "home"
            m.errorText = ""
        case "down", "j", "pgdown", "pagedown":
            m.scroll += 8
        case "up", "k", "pgup", "pageup":
            m.scroll = max(0, m.scroll-8)
        }
        return m, nil
    case "picker":
        switch key {
        case "esc":
            m.mode = "form"
        case "up", "k":
            m.choiceIndex=max(0,m.choiceIndex-1)
        case "down", "j":
            m.choiceIndex=min(max(0,len(m.choices)-1),m.choiceIndex+1)
        case "enter":
            if m.choiceIndex>=0 && m.choiceIndex<len(m.choices) {
                m.formBuffer=m.choices[m.choiceIndex].Value
            }
            m.mode="form"
        }
        return m,nil
    case "form":
        switch key {
        case "?":
            item, ok := m.selectedItem()
            if !ok { return m,nil }
            field:=m.form[m.formIndex].Name
            if field!="context" && field!="project_uuid" &&
                field!="server_uuid" && field!="template_type" {
                m.notice="No remote choice list for this field; enter its value directly."
                return m,nil
            }
            m.busy=true
            return m,m.request("choices","stack","choices","--module",item.Slug,
                "--field",field)
        case "esc":
            m.mode = "home"
            return m, nil
        case "backspace":
            if m.formBuffer != "" {
                _, n := utf8.DecodeLastRuneInString(m.formBuffer)
                m.formBuffer = m.formBuffer[:len(m.formBuffer)-n]
            }
        case "enter", "tab":
            m.form[m.formIndex].Value = strings.TrimSpace(m.formBuffer)
            if m.formIndex < len(m.form)-1 {
                m.formIndex++
                m.formBuffer = m.form[m.formIndex].Value
            } else {
                item, ok := m.selectedItem()
                if !ok { m.mode = "home"; return m, nil }
                m.busy = true
                m.mode = "loading"
                m.pendingArgs = append([]string{"stack", "config-save", "--module", item.Slug},
                    fieldArguments(m.form)...)
                return m, m.request("config-preview", append(
                    []string{"stack", "config-preview", "--module", item.Slug}, fieldArguments(m.form)...)...)
            }
        default:
            if len(m.formBuffer) < 280 {
                m.formBuffer += msg.Key().Text
            }
        }
        return m, nil
    case "confirm":
        switch key {
        case "down", "pgdown", "pagedown": m.scroll += 8
        case "up", "pgup", "pageup": m.scroll = max(0,m.scroll-8)
        case "esc":
            m.mode, m.input, m.pending = "home", "", ""
        case "backspace":
            if m.input != "" { m.input = m.input[:len(m.input)-1] }
        case "enter":
            want := "SAVE"
            if m.pending == "install" { want = "INSTALL" }
            if strings.HasPrefix(m.pending, "operation:") { want = strings.TrimPrefix(m.pending, "operation:") }
            if m.input != want {
                m.notice = "Approval not matched. No changes were made."
                return m, nil
            }
            m.mode = "loading"
            m.busy = true
            switch {
            case m.pending == "config-save":
                args := append(m.pendingArgs, "--approve", m.proposal.Fingerprint, "--yes")
                return m, m.request("saved", args...)
            case m.pending == "install":
                item, ok := m.selectedItem()
                if !ok { m.busy=false; m.mode="home"; return m,nil }
                return m, m.request("installed", "stack", "apply",
                    "--module", item.Slug, "--approve", m.proposal.Fingerprint, "--yes")
            case strings.HasPrefix(m.pending, "operation:"):
                return m, m.request("operation", m.pendingArgs...)
            }
        default:
            if len(m.input) < 16 { m.input += msg.Key().Text }
        }
        return m, nil
    case "search":
        switch key {
        case "esc":
            m.mode = "home"
        case "backspace":
            if m.search != "" { _, n := utf8.DecodeLastRuneInString(m.search); m.search = m.search[:len(m.search)-n] }
        case "enter":
            m.mode = "home"
        default:
            if len(m.search) < 64 { m.search += msg.Key().Text }
        }
        m.selected = 0
        return m, nil
    case "loading":
        return m, nil
    }

    if key == "q" { return m, tea.Quit }
    switch key {
    case "tab":
        switch m.screen {
        case "dashboard": m.screen="stack"
        case "stack": m.screen="host"
        case "host": m.screen="tools"
        default: m.screen="dashboard"
        }
        m.selected, m.selectedOp = 0, 0
    case "0", "h":
        m.screen="dashboard"
    case "1":
        m.screen, m.selected = "stack", 0
    case "2":
        m.screen="host"
    case "3":
        m.screen, m.selectedOp = "tools", 0
    case "up", "k":
        if m.screen == "tools" { m.selectedOp = max(0, m.selectedOp-1) } else { m.selected = max(0, m.selected-1) }
    case "down", "j":
        if m.screen == "tools" { m.selectedOp = min(len(operations)-1, m.selectedOp+1) } else {
            m.selected = min(max(0,len(m.visible())-1), m.selected+1)
        }
    case "/":
        if m.screen == "stack" { m.mode = "search" }
    case "f":
        filters := []string{"", "missing", "review", "blocked"}
        current := 0
        for i, filter := range filters { if filter == m.filter { current = i } }
        m.filter, m.selected = filters[(current+1)%len(filters)], 0
    case "esc":
        m.filter, m.search, m.selected = "", "", 0
    case "r", "enter":
        if m.screen == "dashboard" {
            m.screen="stack"
            return m, nil
        }
        if m.screen == "stack" {
            item, ok := m.selectedItem()
            if !ok { return m, nil }
            m.busy = true
            return m, m.request("detail", "stack", "inspect", "--module", item.Slug)
        }
        if m.screen == "tools" { return m.runOperation() }
        return m, m.request("metrics", "metrics", "--json", "--no-docker")
    case "c":
        if m.screen == "stack" {
            item, ok := m.selectedItem()
            if !ok { return m, nil }
            m.busy = true
            return m, m.request("form", "stack", "inspect", "--module", item.Slug)
        }
    case "p":
        if m.screen == "stack" {
            item, ok := m.selectedItem()
            if !ok { return m, nil }
            m.busy = true
            return m, m.request("install-preview", "stack", "plan", "--module", item.Slug)
        }
    case "u":
        m.busy = true
        return m, m.request("operation", "update", "--check")
    case "U":
        m.pending = "operation:UPDATE"
        m.pendingArgs = []string{"update"}
        m.proposal = Proposal{Diff: "Update the Cooler application from a public signature-verified stable release.\nRunning services are NOT changed."}
        m.mode, m.input = "confirm", ""
    case "R":
        m.busy = true
        return m, m.request("overview", "stack", "overview")
    case "?":
        m.mode = "dialog"
        m.errorText = "0 Dashboard  ·  1 Stack apps  ·  2 Metrics  ·  3 Operations  ·  Tab switch\n"+
            "↑↓ Navigate  ·  / Search  ·  f Filter  ·  Enter/r Review\n"+
            "c Configure selected app  ·  p Preview + approve missing install\n"+
            "u Check Cooler updates  ·  U Confirm app update  ·  R Refresh\n"+
            "All modifications show a preview and require an explicit typed confirmation."
    }
    return m, nil
}

func (m Model) runOperation() (tea.Model, tea.Cmd) {
    if m.selectedOp < 0 || m.selectedOp >= len(operations) { return m, nil }
    op := operations[m.selectedOp]
    if op.Confirm != "" {
        m.pendingArgs = append([]string{}, op.Args...)
        m.pending = "operation:" + op.Confirm
        m.proposal = Proposal{Diff: "Execute: " + strings.Join(op.Args, " ") +
            "\n\nReview privileges, backups and the effect on running workloads."}
        m.input, m.mode = "", "confirm"
        return m, nil
    }
    m.busy = true
    return m, m.request("operation", op.Args...)
}

func formFields(detail Snapshot) []Field {
    item := detail.Items[0]
    pick := func(section, key string) string {
        if detail.Settings[section] == nil { return "" }
        v, ok := detail.Settings[section][key]
        if !ok || v == nil { return "" }
        return fmt.Sprint(v)
    }
    if item.Driver == "coolify" {
        return []Field{
            {"context","Coolify context",pick("coolify","context")},
            {"project_uuid","Project UUID",pick("coolify","project_uuid")},
            {"server_uuid","Server UUID",pick("coolify","server_uuid")},
            {"environment","Environment",pick("coolify","environment")},
            {"template_type","One-click template type",pick("module","template_type")},
        }
    }
    if item.Slug == "wazuh" {
        return []Field{{"wazuh_manager","Existing Wazuh manager",pick("specialized","wazuh_manager")}}
    }
    if item.Slug == "actionsrunner" {
        return []Field{{"runner_kube_context","Kubernetes context",pick("specialized","runner_kube_context")}}
    }
    return []Field{{"environment","Environment",pick("coolify","environment")}}
}

func fieldArguments(fields []Field) []string {
    result := []string{}
    for _, field := range fields {
        if field.Value != "" {
            result = append(result, "--"+strings.ReplaceAll(field.Name,"_","-"), field.Value)
        }
    }
    return result
}

func clamp(num, minValue, maxValue int) int {
    if num < minValue { return minValue }
    if num > maxValue { return maxValue }
    return num
}

func reviewText(item Item) string {
    lines := []string{
        item.Name + " · " + item.Label,
        "Status: " + item.State + "  |  Action: " + item.Action,
        "Driver: " + item.Driver,
        "", item.Explanation, "", "Review / optimization findings:",
    }
    for _, check := range item.Recommendations {
        lines = append(lines, "• "+strings.ToUpper(check.Level)+": "+check.Text)
        if check.Evidence != "" { lines = append(lines, "  Evidence: "+check.Evidence) }
    }
    lines = append(lines, "",
        "These checks are recommendations, NOT unapproved automatic changes.",
        "If a field is not accessible through the official Coolify CLI, Cooler marks it unassessed.")
    return strings.Join(lines, "\n")
}

// Human-readable formatter intentionally only consumes sanitized, typed
// metadata from the stack inventory, never raw environment or secret values.
func labelState(item Item) string {
    if item.State == "existing" && item.Action == "keep" { return "EXISTS" }
    switch item.Action {
    case "install", "install-specialized": return "MISSING"
    case "review": return "REVIEW"
    case "blocked": return "BLOCKED"
    case "manual": return "MANUAL"
    case "skip": return "DISABLED"
    default: return strings.ToUpper(item.State)
    }
}

func card(label string, value int, code string) string {
    return color(fmt.Sprintf(" %-10s %2d ", label, value), code)
}

func color(label, code string) string {
    if os.Getenv("NO_COLOR") != "" { return label }
    return "\x1b[" + code + "m" + label + "\x1b[0m"
}

func truncate(str string, width int) string {
    if width <= 0 { return "" }
    runes := []rune(strings.ReplaceAll(strings.ReplaceAll(str,"\n"," "),"\r"," "))
    if len(runes) <= width { return string(runes) }
    if width == 1 { return "…" }
    return string(runes[:width-1]) + "…"
}

func (m Model) View() tea.View {
    width := max(66, m.width)
    height := max(16, m.height)
    if m.mode == "confirm" || m.mode == "dialog" {
        return m.modalView(width, height)
    }
    if m.mode == "picker" {
        return m.pickerView(width,height)
    }
    var lines []string
    lines = append(lines, color(" COOLER  /  Infrastructure Control Center ", "1;36")+
        color(" [Go TUI] ", "0;90"))
    lines = append(lines, color(" 0 Overview  ", tabColor(m.screen=="dashboard"))+
        color(" 1 Stack Apps  ", tabColor(m.screen=="stack"))+
        color(" 2 Host Metrics  ", tabColor(m.screen=="host"))+
        color(" 3 Operations  ", tabColor(m.screen=="tools"))+
        "   Tab switch   ? help   q quit")
    lines = append(lines, strings.Repeat("─", min(width-2, 95)))
    if m.screen == "dashboard" {
        lines=append(lines,m.dashboardLines(width,height)...)
    } else if m.screen == "host" {
        lines=append(lines, color(" HOST HEALTH · READ ONLY ", "1;36"), "")
        pct:=func(key string)float64{
            if m.host==nil { return -1 }
            if value,ok:=m.host[key].(float64);ok {return value}
            return -1
        }
        lines=append(lines," CPU     "+bar(pct("cpu"),38),
            "         "+historyGraph(m.cpuHistory,60),
            " RAM     "+bar(pct("memory"),38),
            "         "+historyGraph(m.ramHistory,60),
            " DISK    "+bar(pct("disk"),38),"")
        if m.host!=nil {
            for _,key:=range []string{"load","uptime","network_interface","rx_rate","tx_rate","disk_free"}{
                lines=append(lines," "+fmt.Sprintf("%-20s",key)+" "+fmt.Sprint(m.host[key]))
            }
        } else {
            lines=append(lines," Host telemetry is being sampled. Press R to refresh.")
        }
        lines=append(lines,""," Data source: /proc, filesystem statistics and the existing Cooler metrics backend.",
            " No telemetry is sent to external endpoints.")
    } else if m.screen == "tools" {
        lines = append(lines, " Operations · use existing guarded Cooler CLI")
        lines = append(lines, "")
        for i, op := range operations {
            prefix := "  "
            if m.selectedOp == i { prefix = "> " }
            display := prefix + truncate(op.Label, 60)
            if op.Confirm != "" { display += "   [approval required]" }
            if m.selectedOp == i { display = color(display, "1;36") }
            lines = append(lines, display)
        }
    } else {
        sum := m.snapshot.Summary
        lines = append(lines, card("STACK",sum["total"],"1;36")+
            card("EXISTING",sum["existing"],"1;32")+
            card("INSTALL",sum["ready_to_install"],"1;33")+
            card("REVIEW",sum["review"],"1;35")+
            card("BLOCKED",sum["blocked"],"1;31"))
        lines = append(lines, "  ↑↓ Choose app     c Configure     p Install preview"+
            "     Enter Review     / Search     f Filter")
        filter := m.filter
        if filter == "" { filter = "all" }
        lines = append(lines, "  Showing: "+filter+"  ·  Search: "+m.search+
            fmt.Sprintf("  ·  %d modules",len(m.visible())))
        lines = append(lines, strings.Repeat("─", min(width-2, 95)))
        items := m.visible()
        available := max(6, height-14)
        start := clamp(m.selected-available/2, 0, max(0,len(items)-available))
        if width >= 100 {
            left := min(46,width/2)
            right := width-left-4
            var selectedItem Item
            hasSelection := len(items)>0
            if hasSelection { selectedItem = items[clamp(m.selected,0,len(items)-1)] }
            information := []string{
                color(" SERVICE DETAILS ", "1;36"),
                " " + truncate(selectedItem.Name, right-2),
                "",
                " Category  " + truncate(selectedItem.Category, right-13),
                " Driver    " + truncate(selectedItem.Driver, right-13),
                " State     " + truncate(selectedItem.State, right-13),
                " Action    " + truncate(selectedItem.Action, right-13),
                "",
                " " + color("RECOMMENDATIONS","1;35"),
            }
            if hasSelection {
                for _, finding := range selectedItem.Recommendations {
                    information = append(information, " "+truncate(
                        strings.ToUpper(finding.Level)+": "+finding.Text, right-2))
                }
                information = append(information,"",
                    " "+color("c Configure   p Preview","0;36"),
                    " "+color("r Security / health review","0;36"))
            }
            for i:=0; i<available; i++ {
                label := ""
                pos := start+i
                if pos < len(items) {
                    it := items[pos]
                    label = fmt.Sprintf(" %-28s %-10s", truncate(it.Name,28), labelState(it))
                    if pos==m.selected { label=color("> "+label,"1;36") } else { label="  "+label }
                }
                rhs := ""
                if i < len(information) { rhs = information[i] }
                lines = append(lines,label+strings.Repeat(" ",max(2,left-43))+" │ "+rhs)
            }
        } else {
            for i,item := range items[start:min(len(items),start+available)] {
                index := start+i
                label := fmt.Sprintf("%-38s %s",truncate(item.Name,38), labelState(item))
                if index == m.selected { label = color("> "+label,"1;36") } else { label = "  "+label }
                lines = append(lines,label)
            }
            if item,ok := m.selectedItem(); ok {
                lines=append(lines,""," Selected: "+item.Name+" | "+item.Explanation)
            }
        }
    }
    if m.mode == "form" && len(m.form)>0 {
        field := m.form[m.formIndex]
        lines = append(lines,"",color(" CONFIGURE "+strings.ToUpper(field.Label)+" ", "1;33"),
            " Field "+fmt.Sprint(m.formIndex+1)+"/"+fmt.Sprint(len(m.form))+
                " · Enter next · ? choose from discovered resources · Esc cancel",
            " "+field.Label+": "+truncate(m.formBuffer+"▌", width-4))
    }
    if m.mode == "confirm" {
        lines = append(lines,"",color(" CHANGE PREVIEW · NO ACTION YET ", "1;33"))
        for _, line := range strings.Split(m.proposal.Diff,"\n") {
            if len(lines)>=height-5 { break }
            lines=append(lines,truncate(line,width-3))
        }
        expect:="SAVE"
        if m.pending=="install" { expect="INSTALL" }
        if strings.HasPrefix(m.pending,"operation:") { expect=strings.TrimPrefix(m.pending,"operation:") }
        lines=append(lines,"",color(" Type "+expect+" then Enter to approve: ","1;31")+m.input)
    }
    if m.mode == "dialog" {
        lines = append(lines, "", color(" INSPECT / RESULT ", "1;33"))
        for _, line := range strings.Split(m.errorText,"\n") {
            if len(lines)>=height-4 { break }
            lines=append(lines,truncate(line,width-4))
        }
        lines=append(lines," Enter/Esc close")
    }
    if m.mode == "search" { lines=append(lines," Search: "+m.search+"▌  Enter done") }
    if m.busy { lines=append(lines,color(" Checking host / Coolify…","1;33")) }
    lines=append(lines,"",color(" "+truncate(m.notice,width-3),"0;90"))
    // Limit height to the terminal window while retaining action and status.
    if len(lines)>height-1 {
        header:=lines[:min(4,len(lines))]
        tail:=lines[max(4,len(lines)-(height-6)):]
        lines=append(header,tail...)
    }
    view:=tea.NewView(strings.Join(lines,"\n"))
    view.AltScreen=true
    return view
}


func (m Model) pickerView(width,height int) tea.View {
    lines:=[]string{color(" COOLER · SELECT A VERIFIED RESOURCE ","1;36"),
        " ↑↓ navigate  Enter select  Esc return to form",
        " "+truncate(m.choicesNote,width-4),strings.Repeat("─",min(width-2,85))}
    count:=max(4,height-8)
    start:=clamp(m.choiceIndex-count/2,0,max(0,len(m.choices)-count))
    for i,option:=range m.choices[start:min(len(m.choices),start+count)] {
        prefix:="  "
        if i+start==m.choiceIndex {prefix="> "}
        label:=prefix+truncate(option.Label,width-4)
        if i+start==m.choiceIndex {label=color(label,"1;36")}
        lines=append(lines,label)
    }
    lines=append(lines,""," Selection uses IDs from the official Coolify CLI.",
        " No credentials are shown or saved in this picker.")
    v:=tea.NewView(strings.Join(lines,"\n"))
    v.AltScreen=true
    return v
}

func (m Model) modalView(width, height int) tea.View {
    content := m.errorText
    title := " SERVICE INSPECTION / RESULT "
    if m.mode == "confirm" {
        content = m.proposal.Diff
        title = " EXACT CHANGE PREVIEW · NO ACTION YET "
    }
    all := strings.Split(content, "\n")
    capacity := max(5, height-8)
    start := clamp(m.scroll, 0, max(0, len(all)-capacity))
    end := min(len(all), start+capacity)
    lines := []string{
        color(" COOLER  /  "+title,"1;36"),
        strings.Repeat("─",min(width-2,100)),
        fmt.Sprintf(" Review lines %d-%d of %d   ↑↓/PgUp/PgDn scroll   Esc back",
            start+1,end,len(all)),
        "",
    }
    for _, line := range all[start:end] {
        lines=append(lines," "+truncate(line,width-3))
    }
    lines=append(lines,"",strings.Repeat("─",min(width-2,100)))
    if m.mode == "confirm" {
        expected:="SAVE"
        if m.pending=="install" { expected="INSTALL" }
        if strings.HasPrefix(m.pending,"operation:") { expected=strings.TrimPrefix(m.pending,"operation:") }
        lines=append(lines,color(" Type "+expected+" + Enter after reviewing the diff: ","1;33")+m.input)
    } else {
        lines=append(lines," Enter/Esc close · This screen never retries automatically")
    }
    v:=tea.NewView(strings.Join(lines,"\n"))
    v.AltScreen=true
    return v
}

func bar(value float64, width int) string {
    if value < 0 { return "[unknown]" }
    clipped:=min(100,max(0,int(value)))
    count:=clipped*width/100
    return "["+strings.Repeat("█",count)+strings.Repeat("·",width-count)+"] "+
        fmt.Sprintf("%.1f%%",value)
}

func historyGraph(values []float64, width int) string {
    bars:=[]rune("▁▂▃▄▅▆▇█")
    if len(values)==0 { return "No history available" }
    start:=max(0,len(values)-width)
    var out strings.Builder
    for _,value:=range values[start:] {
        n:=max(0,min(7,int(value*7/100)))
        out.WriteRune(bars[n])
    }
    return out.String()
}

func tabColor(active bool) string {
    if active { return "1;36" }
    return "0;90"
}

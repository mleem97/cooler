package app

import (
    "context"
    "encoding/json"
    "strings"
    "testing"

    tea "charm.land/bubbletea/v2"
)

type fake struct {
    calls [][]string
    snapshot []byte
    plan []byte
}
func (f *fake) Call(_ context.Context, args ...string) ([]byte,error) {
    f.calls=append(f.calls,append([]string{},args...))
    if len(args)>1 && args[0]=="stack" {
        switch args[1] {
        case "overview","inspect": return f.snapshot,nil
        case "plan": return f.plan,nil
        case "apply": return []byte(`{"ok":true,"results":["called"]}`),nil
        }
    }
    return []byte("success"),nil
}

func key(s string) tea.KeyPressMsg {
    if len(s)==1 { return tea.KeyPressMsg(tea.Key{Code:rune(s[0]), Text:s}) }
    return tea.KeyPressMsg(tea.Key{Code:tea.KeyEnter})
}

func sample() []byte {
    return []byte(`{"schema":1,"configured":true,"summary":{"total":2,"existing":1,
    "ready_to_install":1,"review":1,"blocked":0},"items":[
    {"slug":"grafana","name":"coolify-grafana","label":"Grafana","category":"Observability",
    "driver":"coolify","state":"missing","action":"install","recommendations":[]},
    {"slug":"loki","name":"coolify-loki","label":"Loki","category":"Observability",
    "driver":"coolify","state":"existing","action":"review","recommendations":[]}]}`)
}

func TestDoesNotInstallWithoutTypedApproval(t *testing.T) {
    f:=&fake{snapshot:sample(),plan:[]byte(`{"schema":1,"module":"grafana","fingerprint":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "eligible":true,"diff":"Only Grafana will be installed"}`)}
    m:=New(f)
    m.screen="stack"
    updated,_:=m.Update(response{Kind:"overview",Data:f.snapshot})
    m=updated.(Model)
    updated,cmd:=m.Update(key("p"))
    m=updated.(Model)
    if cmd==nil { t.Fatal("missing readonly plan") }
    if len(f.calls)!=0 { t.Fatal("side effect from preview key") }
    result:=cmd().(response)
    updated,_=m.Update(result);m=updated.(Model)
    if m.mode!="confirm" { t.Fatalf("want confirmation, got %s",m.mode) }
    updated,_=m.Update(key("x"));m=updated.(Model)
    updated,_=m.Update(key("enter"));m=updated.(Model)
    if len(f.calls)!=1 { t.Fatalf("install attempted before approval: %v",f.calls) }
}

func TestNavigationAndFiltering(t *testing.T) {
    f:=&fake{snapshot:sample()}
    m:=New(f)
    m.screen="stack"
    updated,_:=m.Update(response{Kind:"overview",Data:f.snapshot});m=updated.(Model)
    if len(m.visible())!=2 { t.Fatal("missing catalog entries") }
    updated,_=m.Update(key("f"));m=updated.(Model)
    if len(m.visible())!=1 || m.visible()[0].Slug!="grafana" { t.Fatal("missing filter not applied") }
    updated,_=m.Update(key("f"));m=updated.(Model)
    if len(m.visible())!=1 || m.visible()[0].Slug!="loki" { t.Fatal("review filter not applied") }
}

func TestReviewDoesNotTriggerServiceMutation(t *testing.T) {
    f:=&fake{snapshot:sample()}
    m:=New(f)
    m.screen="stack"
    updated,_:=m.Update(response{Kind:"overview",Data:f.snapshot});m=updated.(Model)
    updated,cmd:=m.Update(key("r"));m=updated.(Model)
    if cmd==nil || len(f.calls)!=0 { t.Fatal("review did not remain asynchronous read-only") }
    result:=cmd().(response)
    if strings.Join(f.calls[0]," ")!="stack inspect --module grafana" {
        t.Fatalf("unexpected backend command %v",f.calls)
    }
    if _,err:=json.Marshal(result);err!=nil { t.Fatal(err) }
}

func TestDynamicFooterInView(t *testing.T) {
    m:=New(&fake{snapshot:sample()})
    m.screen="stack"
    m.width,m.height=120,35
    updated,_:=m.Update(response{Kind:"overview",Data:sample()});m=updated.(Model)
    content:=m.View().Content
    if !strings.Contains(content,"coolify-grafana") || !strings.Contains(content,"Configure") {
        t.Fatal("native dashboard lacks per-app controls")
    }
}

func TestDashboardIsDefaultAndNavigatesToCatalog(t *testing.T) {
    m:=New(&fake{snapshot:sample()})
    m.width,m.height=110,40
    if m.screen!="dashboard" { t.Fatalf("default screen: %s",m.screen) }
    updated,_:=m.Update(response{Kind:"overview",Data:sample()})
    m=updated.(Model)
    output:=m.View().Content
    for _, word:=range []string{"COMMAND CENTER","STACK HEALTH","ATTENTION QUEUE","HOST TELEMETRY","coolify-loki"} {
        if !strings.Contains(output,word) { t.Fatalf("dashboard missing %s",word) }
    }
    updated,_=m.Update(key("enter"));m=updated.(Model)
    if m.screen!="stack" { t.Fatalf("dashboard Enter did not open stack: %s",m.screen) }
    updated,_=m.Update(key("0"));m=updated.(Model)
    if m.screen!="dashboard" { t.Fatalf("dashboard shortcut did not work: %s",m.screen) }
}

func TestFormFieldsPerDriver(t *testing.T) {
    d:=Snapshot{
        Items:[]Item{{Slug:"wazuh",Driver:"agent"}},
        Settings:map[string]map[string]any{"specialized":{"wazuh_manager":"wazuh.local"}},
    }
    fields:=formFields(d)
    if len(fields)!=1 || fields[0].Name!="wazuh_manager" { t.Fatalf("unexpected form %v",fields) }
    args:=fieldArguments(fields)
    if strings.Join(args," ")!="--wazuh-manager wazuh.local" { t.Fatalf("unexpected args %v",args) }
}

func TestGoFormSelectsNamedCoolifyChoices(t *testing.T) {
    f:=&fake{snapshot:sample()}
    m:=New(f)
    m.screen="stack"
    updated,_:=m.Update(response{Kind:"overview",Data:f.snapshot})
    m=updated.(Model)
    m.mode="form"
    m.form=[]Field{{Name:"project_uuid",Label:"Project UUID",Value:""}}
    m.formIndex=0
    updated,cmd:=m.Update(key("?"))
    m=updated.(Model)
    if cmd==nil { t.Fatal("no asynchronous choice lookup") }
    call:=cmd().(response)
    if strings.Join(f.calls[0]," ")!="stack choices --module grafana --field project_uuid" {
        t.Fatalf("untrusted choice lookup: %v",f.calls)
    }
    call.Data=[]byte(`{"field":"project_uuid","choices":[{"label":"Production [project-123456]","value":"project-123456"}],"note":"Identity only"}`)
    updated,_=m.Update(call)
    m=updated.(Model)
    if m.mode!="picker" { t.Fatalf("picker not active: %v",m.mode) }
    updated,_=m.Update(key("enter"))
    m=updated.(Model)
    if m.mode!="form" || m.formBuffer!="project-123456" {
        t.Fatalf("selected ID not returned to form: %q, %q",m.mode,m.formBuffer)
    }
}

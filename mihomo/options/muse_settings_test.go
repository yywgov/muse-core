package options

import (
	"reflect"
	"strings"
	"testing"
)

// 穿云 1.41.0: mips reaches mihomo's tun.stack (it was mapped to mixed before), and the compat
// core's default stack is mihomo's own default.
func TestTunStackMips(t *testing.T) {
	if got := tunStack("mips"); got != "mips" {
		t.Fatalf("tunStack(mips)=%q", got)
	}
	if got := Defaults().TunStack; got != "mips" {
		t.Fatalf("default tun stack=%q", got)
	}
	// a change to/from mips is a real TUN change (HotReload cannot apply it in place)
	if Defaults().SameTun(Settings{EnableTun: true, TunStack: "mips"}) {
		t.Fatal("tun disabled vs enabled must not compare equal")
	}
	a, b := Defaults(), Defaults()
	a.EnableTun, b.EnableTun = true, true
	a.TunStack, b.TunStack = "mips", "mixed"
	if a.SameTun(b) {
		t.Fatal("mips and mixed must not compare equal")
	}
}

// 穿云 1.41.0: custom hosts and Fake-IP reach the mihomo config; invalid hosts are left out.
func TestBuildMuseHostsAndFakeIP(t *testing.T) {
	s := Defaults()
	s.EnableTun = true
	s.EnableFakeDNS = true
	s.MuseHosts = map[string]string{
		"Example.COM": "1.2.3.4", "v6.example.com": "2001:db8::1",
		"nodot": "1.1.1.1", "bad.example.com": "not-an-ip",
	}
	m := build(t, uriProfile(), s, Runtime{})
	hosts, ok := m["hosts"].(map[string]any)
	if !ok || len(hosts) != 2 || hosts["example.com"] != "1.2.3.4" || hosts["v6.example.com"] != "2001:db8::1" {
		t.Fatalf("hosts %v", m["hosts"])
	}
	dns := m["dns"].(map[string]any)
	if dns["enhanced-mode"] != "fake-ip" {
		t.Fatalf("enhanced-mode %v", dns["enhanced-mode"])
	}
	if f, ok := dns["fake-ip-filter"].([]any); !ok || len(f) == 0 {
		t.Fatalf("fake-ip-filter %v", dns["fake-ip-filter"])
	}
	// the app says Fake-IP only takes effect in TUN mode
	s.EnableTun = false
	m = build(t, uriProfile(), s, Runtime{})
	if got := m["dns"].(map[string]any)["enhanced-mode"]; got != "redir-host" {
		t.Fatalf("non-TUN enhanced-mode %v", got)
	}
}

// 穿云 1.41.0: 指定节点 (muse-node-rules) goes before every other rule; a node that is not in
// the profile is dropped (and warned about) instead of failing the start.
func TestBuildMuseNodeRules(t *testing.T) {
	s := Defaults()
	s.MuseNodeRules = []MuseNodeRule{
		{DomainSuffix: []string{"netflix.com", ".disneyplus.com"}, ProcessName: []string{"chrome.exe"}, Outbound: "A"},
		{Domain: []string{"example.org"}, Outbound: "Missing"},
		{PackageName: []string{"com.android.chrome"}, Outbound: "B"},
		{DomainSuffix: []string{"x.com"}, Outbound: ""},
	}
	m := build(t, uriProfile(), s, Runtime{})
	rules := toStrings(m["rules"])
	want := []string{
		"DOMAIN-SUFFIX,netflix.com,A",
		"DOMAIN-SUFFIX,disneyplus.com,A",
		"PROCESS-NAME,chrome.exe,A",
		"PROCESS-NAME,com.android.chrome,B",
		"MATCH,select",
	}
	if !reflect.DeepEqual(rules, want) {
		t.Fatalf("rules:\n%s", strings.Join(rules, "\n"))
	}
	if m["find-process-mode"] != "strict" {
		t.Fatalf("find-process-mode %v", m["find-process-mode"])
	}
	w := strings.Join(s.Warnings(uriProfile()), "\n")
	if !strings.Contains(w, "Missing") {
		t.Fatalf("missing node not warned: %q", w)
	}
}

// 穿云 1.41.0: settings mihomo cannot apply are reported instead of being ignored silently.
func TestMuseWarnings(t *testing.T) {
	if got := Defaults().Warnings(nil); len(got) != 0 {
		t.Fatalf("unexpected default warnings %v", got)
	}
	s := Defaults()
	s.TlsTricks.EnableFragment = true
	s.BalancerStrategy = "sticky-sessions"
	w := strings.Join(s.Warnings(nil), "\n")
	if !strings.Contains(w, "tls-tricks") || !strings.Contains(w, "balancer-strategy") {
		t.Fatalf("warnings %q", w)
	}
}

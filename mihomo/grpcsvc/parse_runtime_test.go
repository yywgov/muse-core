package grpcsvc

import (
	"strings"
	"testing"

	"github.com/yywgov/muse-core/mihomo/hcorepb/hcommon"
	"github.com/yywgov/muse-core/mihomo/hcorepb/hcore"
)

// 穿云 1.41.0: 「查看配置」 uses the same runtime as Start — Android's TUN fd (so the rendered TUN
// has the fd and no auto-route / strict-route) and the control-API port fallback.
func TestRenderConfigMatchesRunningRuntime(t *testing.T) {
	s := New(newFake())
	dir := t.TempDir()
	s.Prepare(dir)
	s.SetTunFD(7)
	settings(t, s, `{"region":"cn","web-secret":"top-secret","enable-tun":true,"enable-clash-api":true,"clash-api-port":0}`)
	cfg := writeProfile(t, dir, clashSub)
	res := s.ParseCore(&hcore.ParseRequest{ConfigPath: cfg})
	if res.ResponseCode != hcommon.ResponseCode_OK {
		t.Fatalf("%v", res)
	}
	for _, want := range []string{"file-descriptor: 7", "auto-route: false", "127.0.0.1:16756"} {
		if !strings.Contains(res.Content, want) {
			t.Fatalf("missing %q in\n%s", want, res.Content)
		}
	}
	if strings.Contains(res.Content, "auto-route: true") || strings.Contains(res.Content, "strict-route") {
		t.Fatalf("fd TUN still carries auto-route/strict-route:\n%s", res.Content)
	}
	if strings.Contains(res.Content, "top-secret") {
		t.Fatal("secret shown")
	}
}

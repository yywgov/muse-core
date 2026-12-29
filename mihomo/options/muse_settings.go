package options

// 穿云 1.41.0: options the app already sends that mihomo can apply — custom hosts (muse-hosts),
// 指定节点 (muse-node-rules) and Fake-IP (enable-fake-dns) — plus warnings for settings mihomo
// cannot apply, so 兼容内核 never ignores the app's settings silently.

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/yywgov/muse-core/mihomo/profile"
)

// MuseNodeRule is one 指定节点 rule (the same JSON the main core reads as config.MuseNodeRule).
type MuseNodeRule struct {
	DomainSuffix []string `json:"domain_suffix,omitempty"`
	Domain       []string `json:"domain,omitempty"`
	ProcessName  []string `json:"process_name,omitempty"`
	PackageName  []string `json:"package_name,omitempty"`
	Outbound     string   `json:"outbound"`
}

// TlsTricks mirrors the app's tls-tricks object; only the switches are read here (mihomo has no
// TLS fragmentation, so they are reported as ignored).
type TlsTricks struct {
	EnableFragment bool `json:"enable-fragment"`
	MixedSniCase   bool `json:"mixed-sni-case"`
	EnablePadding  bool `json:"enable-padding"`
}

// outboundNames are the rule targets that exist in a profile: its proxies and groups, the two
// groups this core adds and the built-in policies.
func outboundNames(p *profile.Profile) map[string]bool {
	names := map[string]bool{
		GroupSelect: true, GroupAuto: true,
		"DIRECT": true, "REJECT": true, "REJECT-DROP": true, "PASS": true, "COMPATIBLE": true, "GLOBAL": true,
	}
	if p == nil {
		return names
	}
	for _, px := range p.Proxies {
		if n, ok := px["name"].(string); ok && n != "" {
			names[n] = true
		}
	}
	for _, g := range p.Groups {
		if n, ok := g["name"].(string); ok && n != "" {
			names[n] = true
		}
	}
	return names
}

// NodeRules maps 指定节点 to mihomo rules. A rule naming a node that is not in the profile (or
// carrying no condition) is dropped instead of failing the start, like the main core. Several
// conditions in one rule match any of them: the app puts everything typed (sites or apps) into
// the same rule, and all of it goes through the chosen node.
func (s Settings) NodeRules(p *profile.Profile) []string {
	if p == nil || len(s.MuseNodeRules) == 0 {
		return nil
	}
	names := outboundNames(p)
	var out []string
	for _, r := range s.MuseNodeRules {
		target := strings.TrimSpace(r.Outbound)
		if target == "" || !names[target] || strings.ContainsAny(target, ",\n") {
			continue
		}
		var conds []string
		for _, v := range r.DomainSuffix {
			v = strings.TrimPrefix(strings.TrimSpace(v), ".")
			if !badPayload(v) {
				conds = append(conds, "DOMAIN-SUFFIX,"+v)
			}
		}
		for _, v := range r.Domain {
			v = strings.TrimSpace(v)
			if !badPayload(v) {
				conds = append(conds, "DOMAIN,"+v)
			}
		}
		for _, v := range append(append([]string(nil), r.ProcessName...), r.PackageName...) {
			v = strings.TrimSpace(v)
			if !badPayload(v) {
				conds = append(conds, "PROCESS-NAME,"+v)
			}
		}
		for _, c := range conds {
			out = append(out, c+","+target)
		}
	}
	return out
}

// hosts puts the valid custom hosts into the config's hosts table (lower-case domain containing a
// dot, and a valid IP), the same rules the main core applies; invalid entries are left out.
func (s Settings) hosts() map[string]any {
	out := map[string]any{}
	for d, ip := range s.MuseHosts {
		d = strings.ToLower(strings.TrimSpace(d))
		ip = strings.TrimSpace(ip)
		if d == "" || !strings.Contains(d, ".") {
			continue
		}
		if _, err := netip.ParseAddr(ip); err != nil {
			continue
		}
		out[d] = ip
	}
	return out
}

// fakeIPExcludeSuffixes mirrors the app's museFakeIpExcludeSuffixes (lib/features/muse/logic/
// rules_tools.dart): local networks, time servers and connectivity checks keep real addresses
// under Fake-IP.
var fakeIPExcludeSuffixes = []string{
	"lan", "local", "localdomain", "localhost", "home.arpa", "internal",
	"msftconnecttest.com", "msftncsi.com", "time.windows.com", "time.nist.gov",
	"pool.ntp.org", "ntp.org", "time.apple.com", "time.android.com", "time.google.com",
	"ntp.aliyun.com", "ntp.tencent.com", "ntp1.aliyun.com", "cn.ntp.org.cn",
	"connectivitycheck.platform.hicloud.com", "connect.rom.miui.com", "wifi.vivo.com.cn",
	"stun.l.google.com", "stun.miwifi.com", "stun.qq.com",
}

// fakeIPFilter is the fake-ip-filter list mihomo needs for the domains above.
func fakeIPFilter() []string {
	out := make([]string, 0, len(fakeIPExcludeSuffixes)+1)
	out = append(out, "localhost")
	for _, s := range fakeIPExcludeSuffixes {
		out = append(out, "+."+s)
	}
	return out
}

// Warnings lists what the app sent that this core cannot apply or had to drop, so those
// settings are never ignored silently (the service logs them at start).
func (s Settings) Warnings(p *profile.Profile) []string {
	var out []string
	if s.TlsTricks.EnableFragment || s.TlsTricks.MixedSniCase || s.TlsTricks.EnablePadding {
		out = append(out, "tls-tricks: TLS fragmentation / SNI case mixing / padding is not supported by 兼容内核 (mihomo); ignored")
	}
	switch strings.ToLower(strings.TrimSpace(s.BalancerStrategy)) {
	case "", "round-robin":
	default:
		out = append(out, fmt.Sprintf("balancer-strategy: %q is not supported by 兼容内核; 自动最快 picks by latency", s.BalancerStrategy))
	}
	if p != nil && len(s.MuseNodeRules) > 0 {
		names := outboundNames(p)
		for _, r := range s.MuseNodeRules {
			target := strings.TrimSpace(r.Outbound)
			if target != "" && !names[target] {
				out = append(out, fmt.Sprintf("muse-node-rules: node %q is not in this profile; rule skipped", target))
			}
		}
	}
	return out
}

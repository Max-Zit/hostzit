package web

import (
	"context"
	"slices"
	"testing"
)

// The firewall request names panels on one address by address and port,
// panels on every address by port.
func TestPanelTargets(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	n := defaultNetwork()
	n.AdminListen, n.PanelListen = "10.0.0.5:443", ":8443"
	if err := e.st.SetSetting(ctx, settingNetwork, n); err != nil {
		t.Fatal(err)
	}
	e.srv.RunningAdmin, e.srv.RunningPanel = "[::]:8442", "[2001:db8::5]:8443"
	ports, addrs := e.srv.panelTargets(ctx)
	slices.Sort(ports)
	if !slices.Equal(ports, []int{8442, 8443}) || !slices.Equal(addrs, []string{"10.0.0.5:443", "[2001:db8::5]:8443"}) {
		t.Fatalf("ports %v addrs %v", ports, addrs)
	}
}

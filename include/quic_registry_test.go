package include

import "testing"

func TestQUICProtocolRegistry(t *testing.T) {
	in, out := InboundRegistry(), OutboundRegistry()
	for _, protocol := range []string{"hysteria", "hysteria2", "tuic"} {
		want := protocol == "tuic"
		if _, ok := in.CreateOptions(protocol); ok != want {
			t.Errorf("inbound %s registered = %v, want %v", protocol, ok, want)
		}
		if _, ok := out.CreateOptions(protocol); ok != want {
			t.Errorf("outbound %s registered = %v, want %v", protocol, ok, want)
		}
	}
	if _, ok := ServiceRegistry().CreateOptions("hysteria-realm"); ok {
		t.Error("unexpected Hysteria Realm service")
	}
}

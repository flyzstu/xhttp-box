//go:build with_udpx

package udpx

import (
	"encoding/json"
	"testing"
	"time"

	L "github.com/sagernet/sing-box/protocol/udpx/internal/link"
	"github.com/stretchr/testify/require"
)

func TestValidateSecurityAdaptiveConfig(t *testing.T) {
	valid := []Security{
		{},
		{PathStrategy: "round_robin"},
		{PathStrategy: "adaptive"},
		{PathStrategy: "adaptive", PathExplore: true},
		{FEC: true, FECPolicy: "fixed"},
		{FEC: true, FECPolicy: "auto"},
		{CC: "cubic"},
		{CC: "bbr"},
		{CC: "bbr_quiche"},
		{CC: "brutal"},
	}
	for _, o := range valid {
		require.NoError(t, validateSecurity(o))
	}
	invalid := []Security{
		{PathStrategy: "bogus"},
		{FECPolicy: "bogus"},
		{FECPolicy: "auto"},
		{PathExplore: true},
		{PathStrategy: "round_robin", PathExplore: true},
		{CC: "quiche"},
		{CC: "BBR_QUICHE"},
		{CC: "bbr "},
	}
	for _, o := range invalid {
		require.Error(t, validateSecurity(o))
	}
}

func TestAdaptiveConfigJSONCompatibility(t *testing.T) {
	var legacy Security
	require.NoError(t, json.Unmarshal([]byte(`{"fec":true,"cc":"bbr"}`), &legacy))
	require.NoError(t, validateSecurity(legacy))
	require.Empty(t, legacy.PathStrategy)
	require.Empty(t, legacy.FECPolicy)
	require.False(t, legacy.PathExplore)

	var quiche Security
	require.NoError(t, json.Unmarshal([]byte(`{"cc":"bbr_quiche"}`), &quiche))
	require.NoError(t, validateSecurity(quiche))
	require.Equal(t, "bbr_quiche", quiche.CC)

	var cfg Security
	require.NoError(t, json.Unmarshal([]byte(`{"fec":true,"path_strategy":"adaptive","fec_policy":"auto","path_explore":true}`), &cfg))
	require.NoError(t, validateSecurity(cfg))
	require.Equal(t, "adaptive", cfg.PathStrategy)
	require.Equal(t, "auto", cfg.FECPolicy)
	require.True(t, cfg.PathExplore)
	data, err := json.Marshal(cfg)
	require.NoError(t, err)
	var round Security
	require.NoError(t, json.Unmarshal(data, &round))
	require.Equal(t, cfg, round)
}

func TestConfigureSessionDefaultsAndAdaptive(t *testing.T) {
	clock := L.NewManualClock(time.Now())
	a, b := L.NewMockPair(clock, 0)
	tr, err := newSession(a, true, false, "")
	require.NoError(t, err)
	require.NoError(t, configureSession(tr, Security{}))
	_ = tr.Close()
	_ = b.Close()

	for _, cc := range []string{"cubic", "bbr", "bbr_quiche", "brutal"} {
		a, b = L.NewMockPair(clock, 0)
		tr, err = newSession(a, true, true, cc)
		require.NoError(t, err, cc)
		require.NoError(t, tr.SetActivePaths(4), cc)
		_ = tr.Close()
		_ = b.Close()
	}
	a, b = L.NewMockPair(clock, 0)
	tr, err = newSession(a, true, true, "bbr")
	require.NoError(t, err)
	require.NoError(t, tr.SetActivePaths(4))
	require.NoError(t, configureSession(tr, Security{
		PathStrategy: "adaptive",
		PathExplore:  true,
		FEC:          true,
		FECPolicy:    "auto",
	}))
	_ = tr.Close()
	_ = b.Close()
}

package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"tailscale.com/cmd/tailscaled/childproc"
	"tailscale.com/envknob"
	"tailscale.com/envknob/featureknob"
	"tailscale.com/feature"
	"tailscale.com/ipn"
	"tailscale.com/ipn/store"
	"tailscale.com/tsnet"
	"tailscale.com/types/logger"
)

// Never substitute ListenSSH (TCP ACL only) for the Tailscale SSH policy.
// The SDK's registered server owns admission, host keys and session lifetime.
func checkSSH() error {
	if !feature.IsRegistered("ssh") || childproc.Code["ssh"] == nil || !envknob.CanSSHD() ||
		envknob.SSHIgnoreTailnetPolicy() || envknob.SSHPolicyFile() != "" ||
		featureknob.CanRunTailscaleSSH() != nil {
		return errors.New("ssh_server: Tailscale SSH unavailable or policy override enabled")
	}
	return nil
}

func runSSHChild(args []string) error {
	if len(args) > 0 {
		switch args[0] {
		case "ssh", "sftp", "ssh-monitor", "ssh-fwd":
			if fn := childproc.Code[args[0]]; fn != nil {
				return fn(args[1:])
			}
		}
	}
	return errors.New("unknown SSH helper")
}

type prefsClient interface {
	EditPrefs(context.Context, *ipn.MaskedPrefs) (*ipn.Prefs, error)
}

func enableSSH(ctx context.Context, c prefsClient) error {
	req := &ipn.MaskedPrefs{RunSSHSet: true}
	req.RunSSH = true
	p, err := c.EditPrefs(ctx, req)
	if err != nil || p == nil || !p.RunSSH {
		return errors.New("ssh_server: tsnet rejected RunSSH")
	}
	return nil
}

// RunSSH is an instance option, not a durable authorization. A previous
// start must never enable the port while a new instance is starting.
type serviceStore struct{ ipn.StateStore }

func stripSSH(k ipn.StateKey, b []byte) ([]byte, error) {
	if len(b) == 0 || !(strings.HasPrefix(string(k), "profile-") || k == ipn.LegacyGlobalDaemonStateKey) {
		return b, nil
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(b, &fields); err != nil {
		return nil, errors.New("invalid tsnet profile")
	}
	changed := false
	for name := range fields {
		if strings.EqualFold(name, "RunSSH") && string(fields[name]) != "false" {
			fields[name] = json.RawMessage("false")
			changed = true
		}
	}
	if !changed {
		return b, nil
	}
	return json.Marshal(fields)
}
func (s serviceStore) ReadState(k ipn.StateKey) ([]byte, error) {
	b, err := s.StateStore.ReadState(k)
	if err != nil {
		return nil, err
	}
	return stripSSH(k, b)
}
func (s serviceStore) WriteState(k ipn.StateKey, b []byte) error {
	clean, err := stripSSH(k, b)
	if err != nil {
		return err
	}
	return s.StateStore.WriteState(k, clean)
}
func prepareStore(s *tsnet.Server) error {
	if s.Dir == "" {
		return errors.New("missing tsnet state directory")
	}
	if err := os.MkdirAll(s.Dir, 0700); err != nil {
		return err
	}
	disk, err := store.New(logger.Discard, filepath.Join(s.Dir, "tailscaled.state"))
	if err != nil {
		return err
	}
	s.Store = serviceStore{disk}
	return nil
}

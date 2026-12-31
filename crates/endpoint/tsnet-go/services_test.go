package main

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/ipn"
	"tailscale.com/ipn/store/mem"
	"testing"
	"time"
)

type fakePrefs struct{ accepted bool }

func (f fakePrefs) EditPrefs(_ context.Context, p *ipn.MaskedPrefs) (*ipn.Prefs, error) {
	if !p.RunSSHSet || !p.RunSSH || p.WantRunningSet {
		return nil, errors.New("invalid mask")
	}
	return &ipn.Prefs{RunSSH: f.accepted}, nil
}
func TestBatch135SSHAdmission(t *testing.T) {
	if err := checkSSH(); err != nil {
		t.Fatal(err)
	}
	if enableSSH(t.Context(), fakePrefs{false}) == nil {
		t.Fatal("ignored RunSSH refusal")
	}
	if err := enableSSH(t.Context(), fakePrefs{true}); err != nil {
		t.Fatal(err)
	}
	if runSSHChild([]string{"unsupported"}) == nil {
		t.Fatal("unexpected child")
	}
	t.Setenv("TS_DEBUG_SSH_IGNORE_TAILNET_POLICY", "true")
	if checkSSH() == nil {
		t.Fatal("accepted policy override")
	}
}
func TestBatch135SSHRestart(t *testing.T) {
	m := new(mem.Store)
	s := serviceStore{m}
	input := []byte(`{"RunSSH":true,"Other":1}`)
	want := `{"Other":1,"RunSSH":false}`
	for _, key := range []ipn.StateKey{"profile-1234", ipn.LegacyGlobalDaemonStateKey} {
		if err := m.WriteState(key, input); err != nil {
			t.Fatal(err)
		}
		if b, err := s.ReadState(key); err != nil || string(b) != want {
			t.Fatal("read inherited SSH")
		}
		if err := s.WriteState(key, input); err != nil {
			t.Fatal(err)
		}
		if b, err := m.ReadState(key); err != nil || string(b) != want {
			t.Fatal("wrote durable SSH")
		}
	}
	if v, err := stripSSH("unrelated", input); err != nil || string(v) != string(input) {
		t.Fatal("other record mutated")
	}
}

type fakeInbox struct {
	body       string
	size       int64
	gets, acks int
	fail       bool
}

func (*fakeInbox) AwaitWaitingFiles(context.Context, time.Duration) ([]apitype.WaitingFile, error) {
	return nil, nil
}
func (c *fakeInbox) GetWaitingFile(context.Context, string) (io.ReadCloser, int64, error) {
	c.gets++
	return io.NopCloser(strings.NewReader(c.body)), c.size, nil
}
func (c *fakeInbox) DeleteWaitingFile(context.Context, string) error {
	c.acks++
	if c.fail {
		return errors.New("ack failed")
	}
	return nil
}
func testInbox(t *testing.T) (*os.Root, string) {
	dir := filepath.Join(t.TempDir(), "Taildrop")
	r, err := openInbox(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	return r, dir
}
func TestBatch135InboxAck(t *testing.T) {
	r, dir := testInbox(t)
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	c := &fakeInbox{body: "new", size: 3, fail: true}
	w := apitype.WaitingFile{Name: "a.txt", Size: 3}
	if saveWaiting(t.Context(), c, r, w) == nil || c.acks != 1 {
		t.Fatal("expected failed ack")
	}
	c.fail = false
	if err := saveWaiting(t.Context(), c, r, w); err != nil || c.acks != 2 {
		t.Fatal("retry failed", err)
	}
	for name, want := range map[string]string{"a.txt": "old", "a (1).txt": "new"} {
		b, err := r.ReadFile(name)
		if err != nil || string(b) != want {
			t.Fatal("content")
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 2 {
		t.Fatal("leftover temporary or duplicate")
	}
}
func TestBatch135InboxReject(t *testing.T) {
	r, dir := testInbox(t)
	c := &fakeInbox{body: "hi", size: 3}
	for _, name := range []string{"", ".", "..", "../out", "/root", "sub/file", "a\\b", "a\nb", "c:x", ".sb-incoming-1"} {
		if saveWaiting(t.Context(), c, r, apitype.WaitingFile{Name: name, Size: 3}) == nil || c.gets != 0 {
			t.Fatal("accepted unsafe name")
		}
	}
	if saveWaiting(t.Context(), c, r, apitype.WaitingFile{Name: "x", Size: 3}) == nil || c.acks != 0 {
		t.Fatal("short read ack")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	c.size = 2
	if saveWaiting(ctx, c, r, apitype.WaitingFile{Name: "y", Size: 2}) == nil || c.acks != 0 {
		t.Fatal("cancel ack")
	}
	if e, err := os.ReadDir(dir); err != nil || len(e) > 0 {
		t.Fatal("incomplete file visible")
	}
}
func TestBatch135InboxSymlink(t *testing.T) {
	r, dir := testInbox(t)
	if err := os.Symlink(dir, dir+"-alias"); err != nil {
		t.Fatal(err)
	}
	if _, err := openInbox(dir + "-alias"); err == nil {
		t.Fatal("symlink root")
	}
	target := filepath.Join(filepath.Dir(dir), "outside")
	if err := os.Symlink(target, filepath.Join(dir, "data")); err != nil {
		t.Fatal(err)
	}
	if err := saveWaiting(t.Context(), &fakeInbox{}, r, apitype.WaitingFile{Name: "data"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatal("external file touched")
	}
	if s, err := r.Stat("data (1)"); err != nil || s.Size() != 0 || s.Mode().Perm()&0077 != 0 {
		t.Fatal("private empty file")
	}
}

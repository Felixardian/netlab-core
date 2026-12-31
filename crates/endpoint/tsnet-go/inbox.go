package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/envknob"
	"tailscale.com/feature"
	_ "tailscale.com/feature/taildrop"
)

func canReceive() bool { return feature.IsRegistered("taildrop") && envknob.CanTaildrop() }
func openInbox(dir string) (*os.Root, error) {
	if !canReceive() {
		return nil, errors.New("taildrop_directory: receiving disabled")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(filepath.Clean(dir))
	if err != nil || !info.IsDir() {
		return nil, errors.New("taildrop_directory: expected a directory, not a symlink")
	}
	return os.OpenRoot(dir)
}

type inboxClient interface {
	AwaitWaitingFiles(context.Context, time.Duration) ([]apitype.WaitingFile, error)
	GetWaitingFile(context.Context, string) (io.ReadCloser, int64, error)
	DeleteWaitingFile(context.Context, string) error
}

func validName(name string) bool {
	return utf8.ValidString(name) && filepath.IsLocal(name) && name != "." && name != ".." &&
		!strings.ContainsAny(name, "/\\:") && strings.IndexFunc(name, unicode.IsControl) < 0 &&
		!strings.HasPrefix(name, ".sb-incoming-")
}

// Root.Link publishes a complete file with no replace, even across
// concurrent endpoints. On a failed acknowledgement an identical local
// copy makes the next delivery idempotent. Never follow an existing link.
func saveWaiting(ctx context.Context, c inboxClient, root *os.Root, file apitype.WaitingFile) error {
	if !validName(file.Name) || file.Size < 0 {
		return errors.New("invalid waiting file")
	}
	src, size, err := c.GetWaitingFile(ctx, file.Name)
	if err != nil {
		return err
	}
	defer src.Close()
	if size != file.Size {
		return errors.New("waiting file changed")
	}
	tmp := ".sb-incoming-" + rand.Text()
	dst, err := root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer root.Remove(tmp)
	digest := sha256.New()
	n, err := io.Copy(io.MultiWriter(dst, digest), src)
	if err == nil && n != size {
		err = io.ErrUnexpectedEOF
	}
	if err == nil {
		err = dst.Sync()
	}
	closeErr := dst.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	ext := filepath.Ext(file.Name)
	for i := 0; i < 1000; i++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		name := file.Name
		if i > 0 {
			name = fmt.Sprintf("%s (%d)%s", strings.TrimSuffix(file.Name, ext), i, ext)
		}
		err = root.Link(tmp, name)
		if errors.Is(err, os.ErrExist) {
			if !sameContents(root, name, n, digest.Sum(nil)) {
				continue
			}
		} else if err != nil {
			return err
		}
		directory, err := root.Open(".")
		if err != nil {
			return err
		}
		err = directory.Sync()
		directory.Close()
		if err != nil {
			return err
		}
		return c.DeleteWaitingFile(ctx, file.Name)
	}
	return errors.New("too many name collisions")
}
func sameContents(root *os.Root, name string, size int64, want []byte) bool {
	info, err := root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Size() != size {
		return false
	}
	f, err := root.Open(name)
	if err != nil {
		return false
	}
	defer f.Close()
	current, err := f.Stat()
	if err != nil || !os.SameFile(info, current) {
		return false
	}
	h := sha256.New()
	n, err := io.Copy(h, f)
	return err == nil && n == size && string(h.Sum(nil)) == string(want)
}
func (n *node) receiveLoop() {
	defer n.inboxWG.Done()
	for n.ctx.Err() == nil {
		files, err := n.client.AwaitWaitingFiles(n.ctx, 30*time.Second)
		failed := err != nil
		for _, file := range files {
			if n.ctx.Err() != nil {
				return
			}
			if err := saveWaiting(n.ctx, n.client, n.inbox, file); err != nil {
				failed = true
			}
		}
		n.mu.Lock()
		n.inboxError = failed
		n.mu.Unlock()
		if failed || len(files) == 0 {
			select {
			case <-n.ctx.Done():
				return
			case <-time.After(2 * time.Second):
			}
		}
	}
}

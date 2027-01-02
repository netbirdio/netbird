//go:build linux || darwin || freebsd || windows

package handoff

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/client/internal/filedrop"
	"github.com/netbirdio/netbird/client/internal/ipcauth"
)

func TestHandoffDeliversFilesAcrossBatches(t *testing.T) {
	dir := t.TempDir()
	const count = batchSize*2 + 3
	for i := range count {
		writeFile(t, filepath.Join(dir, "docs", fmt.Sprintf("f%03d.txt", i)), fmt.Sprintf("content of %d", i))
	}

	payloads, sources, served := startHandoff(t, filepath.Join(dir, "docs"))
	require.Len(t, payloads, count)
	assert.Equal(t, []string{filepath.Join(dir, "docs")}, sources, "sources should come through")

	for i, p := range payloads {
		assert.Equal(t, fmt.Sprintf("docs/f%03d.txt", i), p.Meta.Path, "payloads should keep the sender's order")
		assert.Equal(t, fmt.Sprintf("content of %d", i), readPayload(t, p, 0), "payload %d should read its own file", i)
	}
	assert.Equal(t, "of 5", readPayload(t, payloads[5], 8), "a payload should resume from an offset")
	assert.Equal(t, "content of 1", readPayload(t, payloads[1], 0), "an earlier batch should be fetched again")

	filedrop.ReleasePayloads(payloads)
	assert.NoError(t, <-served, "the sender should stop cleanly once the daemon is done")
}

func TestHandoffRefusesFileChangedAfterListing(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "a.txt")
	writeFile(t, file, "short")

	payloads, _, _ := startHandoff(t, file)
	writeFile(t, file, "much longer now")

	_, err := payloads[0].Open(0)
	assert.ErrorIs(t, err, filedrop.ErrSourceUnavailable, "a file whose size changed should not be sent")
	filedrop.ReleasePayloads(payloads)
}

func TestHandoffFailsWhenSenderLeaves(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a.txt"), "a")

	sel, err := Collect([]string{filepath.Join(dir, "a.txt")}, false)
	require.NoError(t, err)
	sender, err := NewSender(sel)
	require.NoError(t, err)
	served := make(chan error, 1)
	go func() { served <- sender.Serve(context.Background()) }()

	payloads, _, err := Receive(selfIdentity(t), sender.Addr())
	require.NoError(t, err)
	sender.Close()
	if err := <-served; err != nil {
		t.Logf("handoff sender stopped: %v", err)
	}

	_, err = payloads[0].Open(0)
	assert.ErrorIs(t, err, filedrop.ErrSourceUnavailable, "files cannot be fetched once the sender is gone")
	filedrop.ReleasePayloads(payloads)
}

func TestHandoffStopsMidFileWhenSenderLeaves(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "big.bin"), strings.Repeat("x", 1<<20))

	sel, err := Collect([]string{filepath.Join(dir, "big.bin")}, false)
	require.NoError(t, err)
	sender, err := NewSender(sel)
	require.NoError(t, err)
	served := make(chan error, 1)
	go func() { served <- sender.Serve(context.Background()) }()

	payloads, _, err := Receive(selfIdentity(t), sender.Addr())
	require.NoError(t, err)
	t.Cleanup(func() { filedrop.ReleasePayloads(payloads) })

	r, err := payloads[0].Open(0)
	require.NoError(t, err)
	defer func() { _ = r.Close() }()

	sender.Close()
	if err := <-served; err != nil {
		t.Logf("handoff sender stopped: %v", err)
	}

	// The open file stays readable on its own, so only the watcher can stop the
	// read; one byte per attempt keeps data left until it does.
	buf := make([]byte, 1)
	assert.Eventually(t, func() bool {
		_, err := r.Read(buf)
		return errors.Is(err, filedrop.ErrSourceUnavailable)
	}, 5*time.Second, 10*time.Millisecond, "a file being read should fail once the sender is gone")
}

func startHandoff(t *testing.T, paths ...string) ([]filedrop.Payload, []string, <-chan error) {
	t.Helper()
	sel, err := Collect(paths, true)
	require.NoError(t, err)
	sender, err := NewSender(sel)
	require.NoError(t, err)
	t.Cleanup(sender.Close)

	served := make(chan error, 1)
	go func() { served <- sender.Serve(context.Background()) }()

	payloads, sources, err := Receive(selfIdentity(t), sender.Addr())
	require.NoError(t, err)
	return payloads, sources, served
}

func selfIdentity(t *testing.T) ipcauth.Identity {
	t.Helper()
	id, err := ipcauth.CurrentProcessIdentity()
	require.NoError(t, err)
	return id
}

func readPayload(t *testing.T, p filedrop.Payload, offset int64) string {
	t.Helper()
	r, err := p.Open(offset)
	require.NoError(t, err)
	defer func() { _ = r.Close() }()
	data, err := io.ReadAll(r)
	require.NoError(t, err)
	return string(data)
}

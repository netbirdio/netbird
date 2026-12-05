// Command catalogsync regenerates the Agent Network model catalog
// (catalog/models.json) from the hand-edited catalog/models.yaml, taking
// rates and context windows from models.dev and cross-checking them
// against LiteLLM. It writes a markdown report of everything that changed
// or needs a human, which the nightly workflow uses as the pull request
// body. Run it from the repository root:
//
//	go run ./management/internals/modules/agentnetwork/catalog/catalogsync
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/netbirdio/netbird/management/internals/modules/agentnetwork/catalog"
)

const (
	modelsDevURL = "https://models.dev/api.json"
	liteLLMURL   = "https://raw.githubusercontent.com/BerriAI/litellm/main/model_prices_and_context_window.json"
	// maxSourceBytes bounds each download; both documents are a few MB.
	maxSourceBytes = 64 << 20
	fetchTimeout   = time.Minute
)

func main() {
	dir := flag.String("dir", "management/internals/modules/agentnetwork/catalog", "catalog package directory holding models.yaml and models.json")
	mdSrc := flag.String("models-dev", modelsDevURL, "models.dev api.json URL or local file")
	llSrc := flag.String("litellm", liteLLMURL, "LiteLLM model_prices_and_context_window.json URL or local file")
	reportPath := flag.String("report", "", "write the markdown report here instead of stdout")
	flag.Parse()

	if err := run(*dir, *mdSrc, *llSrc, *reportPath); err != nil {
		fmt.Fprintln(os.Stderr, "catalogsync:", err)
		os.Exit(1)
	}
}

func run(dir, mdSrc, llSrc, reportPath string) error {
	specData, err := os.ReadFile(filepath.Join(dir, "models.yaml"))
	if err != nil {
		return err
	}
	sp, err := parseSpec(specData)
	if err != nil {
		return err
	}
	jsonPath := filepath.Join(dir, "models.json")
	prevData, err := os.ReadFile(jsonPath)
	if err != nil {
		return err
	}
	prev, err := catalog.ParseModels(prevData)
	if err != nil {
		return fmt.Errorf("current models.json: %w", err)
	}

	var src sources
	if err := load(mdSrc, &src.md); err != nil {
		return fmt.Errorf("models.dev: %w", err)
	}
	if err := load(llSrc, &src.ll); err != nil {
		return fmt.Errorf("LiteLLM: %w", err)
	}

	rep := newReport(time.Now().UTC())
	next, err := syncCatalog(sp, src, prev, rep)
	if err != nil {
		return err
	}
	out, err := catalog.MarshalModels(next)
	if err != nil {
		return err
	}
	// Round-trip through the catalog's own validation so the job fails here
	// rather than in the build that embeds the file.
	if _, err := catalog.ParseModels(out); err != nil {
		return fmt.Errorf("generated models.json: %w", err)
	}
	if !bytes.Equal(out, prevData) {
		if err := os.WriteFile(jsonPath, out, 0o600); err != nil {
			return err
		}
	}

	md := rep.markdown()
	if reportPath == "" {
		_, err := io.WriteString(os.Stdout, md)
		return err
	}
	return os.WriteFile(reportPath, []byte(md), 0o600)
}

// load decodes a JSON document from an https URL or a local file.
func load(src string, v any) error {
	var data []byte
	var err error
	switch {
	case strings.HasPrefix(src, "https://"):
		data, err = fetch(src)
	case strings.Contains(src, "://"):
		return errors.New("only https URLs are accepted")
	default:
		data, err = os.ReadFile(src)
	}
	if err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}

func fetch(url string) ([]byte, error) {
	client := &http.Client{Timeout: fetchTimeout}
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxSourceBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxSourceBytes {
		return nil, fmt.Errorf("GET %s: response exceeds %d bytes", url, maxSourceBytes)
	}
	return data, nil
}

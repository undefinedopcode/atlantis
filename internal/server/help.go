package server

import (
	_ "embed"
	"encoding/json"
	"net/http"
	"sync"
)

// help.json is the API catalogue: every control method with its input and
// output schemas, and the terminal's block methods. The schemas come from
// tuxosaurus (github.com/wesleygrimes/tuxosaurus, MIT License, Copyright (c)
// 2026 Wes Grimes), filtered to what atlantis implements, with atlantis's
// own methods added; TestHelpCatalogue keeps it honest.
//
//go:embed help.json
var helpJSON []byte

var (
	helpOnce    sync.Once
	helpCatalog object
)

// help is the catalogue (help.all, GET /api/help). Callers mustn't change it.
func help() object {
	helpOnce.Do(func() {
		if err := json.Unmarshal(helpJSON, &helpCatalog); err != nil {
			panic(err)
		}
		delete(helpCatalog, "_source")
	})
	return helpCatalog
}

func serveHelp(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(help())
}

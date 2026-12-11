package ui

import (
	"embed"
	"io/fs"
	"net/http"
)

//go:embed dist/*
var distFS embed.FS

// Handler serves the embedded single-binary 5-Second Review Console UI.
func Handler() http.Handler {
	sub, err := fs.Sub(distFS, "dist")
	if err != nil {
		panic("embedded ui dist missing: " + err.Error())
	}
	return http.FileServer(http.FS(sub))
}

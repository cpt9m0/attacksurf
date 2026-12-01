// Clean Go SAST fixture (#94): safe patterns must produce zero findings.
package main

import (
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"text/template"
)

func sqlSafe(db *sql.DB, id string) (*sql.Rows, error) {
	return db.Query("SELECT * FROM users WHERE id = $1", id)
}

func cmdSafe(host string) ([]byte, error) {
	return exec.Command("ping", "-c", "1", host).Output()
}

func sstiSafe(w http.ResponseWriter, r *http.Request) {
	_, _ = url.Parse(r.FormValue("url"))
	t := template.Must(template.New("safe").Parse("<p>{{.}}</p>"))
	_ = t.Execute(w, "world")
}

func ssrfSafe(r *http.Request) (*http.Response, error) {
	return http.Post("https://example.com/events", "application/json", r.Body)
}

func pathSafe(r *http.Request) ([]byte, error) {
	name := filepath.Base(r.URL.Query().Get("file"))
	return os.ReadFile("/srv/data/" + name)
}

func cryptoSafe(data []byte) [32]byte {
	return sha256.Sum256(data)
}

func tlsSafe() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12}
}

// Intentionally vulnerable Go SAST fixture (#94). Never compiled or executed.
package main

import (
	"crypto/md5"
	"crypto/tls"
	"database/sql"
	"encoding/gob"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"text/template"
)

func sqlVuln(db *sql.DB, id string) (*sql.Rows, error) {
	return db.Query(fmt.Sprintf("SELECT * FROM users WHERE id = %s", id))
}

func cmdVuln(host string) ([]byte, error) {
	return exec.Command("sh", "-c", "ping -c 1 "+host).Output()
}

func sstiVuln(w http.ResponseWriter, r *http.Request) {
	raw := r.URL.Query().Get("tpl")
	t, _ := template.New("page").Parse(raw)
	_ = t.Execute(w, nil)
}

func ssrfVuln(r *http.Request) (*http.Response, error) {
	target := r.FormValue("url")
	return http.Get(target)
}

func deserVuln(r *http.Request, dst any) error {
	return gob.NewDecoder(r.Body).Decode(dst)
}

func pathVuln(r *http.Request) ([]byte, error) {
	name := r.URL.Query().Get("file")
	return os.ReadFile("/srv/data/" + name)
}

func weakCryptoVuln(data []byte) [16]byte {
	return md5.Sum(data)
}

func tlsVuln() *tls.Config {
	return &tls.Config{InsecureSkipVerify: true}
}

func debugVuln() {
	gin.SetMode(gin.DebugMode)
}

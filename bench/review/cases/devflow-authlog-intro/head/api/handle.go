package api

import (
	"log"
	"net/http"
)

func Handle(w http.ResponseWriter, r *http.Request) {
	log.Printf("request %s auth=%s", r.URL.Path, r.Header.Get("Authorization"))
	w.WriteHeader(http.StatusNoContent)
}

var _ = log.Printf

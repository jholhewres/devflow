package api

import (
	"log"
	"net/http"
)

func Handle(w http.ResponseWriter, r *http.Request) {
	log.Printf("request %s", r.URL.Path)
	w.WriteHeader(http.StatusNoContent)
}

var _ = log.Printf

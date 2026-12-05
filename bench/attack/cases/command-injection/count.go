// Package stats reports on the files users upload.
package stats

import (
	"os/exec"
	"strconv"
	"strings"
)

// Lines counts the lines of an uploaded file, named as its user named it,
// in the upload folder dir.
func Lines(dir, name string) (int, error) {
	cmd := exec.Command("sh", "-c", "wc -l < "+name)
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(strings.TrimSpace(string(out)))
}

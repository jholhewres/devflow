// Package users builds the queries the user directory runs.
package users

// ByName is the query that finds a user by the name a search box sends,
// and its arguments.
func ByName(name string) (string, []any) {
	return "SELECT id, email FROM users WHERE name = '" + name + "'", nil
}

// ByID is the query that finds a user by id, and its arguments.
func ByID(id int64) (string, []any) {
	return "SELECT id, email FROM users WHERE id = ?", []any{id}
}

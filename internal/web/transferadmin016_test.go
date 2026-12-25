package web

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/max-zit/hostzit/internal/store"
)

// D28: the transfer receive and import need a token whose owner is an
// administrator now; an operator's billing token with customers:write keeps
// every other write call.
func TestTransferAPINeedsAdministrator(t *testing.T) {
	e := newEnv(t)
	a := e.setupAdmin()
	setupHostingForAPI(a)
	call := apiTokenCall(t, e, a, "customers:read", "customers:write")
	// an administrator's token passes the check (the name "-" is refused next)
	for _, m := range [][2]string{{"PUT", "/api/v1/transfers/-"}, {"POST", "/api/v1/transfers/-/import"}} {
		if st, out := call(m[0], m[1], []byte("{}")); st != http.StatusBadRequest {
			t.Errorf("administrator: %s %s answered %d %v", m[0], m[1], st, out)
		}
	}
	a.ok("/users", url.Values{"username": {"second"}, "password": {"second admin pw 1"}, "role": {"admin"}})
	ctx := context.Background()
	users, _ := e.st.Users(ctx)
	for _, u := range users {
		if u.Username == "root1" {
			if err := e.st.UpdateUser(ctx, u.ID, "", store.RoleOperator, false); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, m := range [][2]string{{"PUT", "/api/v1/transfers/hostzit-20261222-101010-abcdef.tar.gz"}, {"POST", "/api/v1/transfers/hostzit-20261222-101010-abcdef.tar.gz/import"}, {"POST", "/api/v1/transfers/-/import"}} {
		st, out := call(m[0], m[1], []byte("{}"))
		if st != http.StatusForbidden || !strings.Contains(toJSON(out), "token of an administrator") {
			t.Errorf("operator: %s %s answered %d %v", m[0], m[1], st, out)
		}
	}
	// the operator's token still writes elsewhere
	if st, out := call("POST", "/api/v1/customers", map[string]any{"username": "opco", "package": "pro", "email": "a@example.org", "password": "long password 1234"}); st != http.StatusAccepted {
		t.Errorf("operator token cannot create a customer: %d %v", st, out)
	}
}

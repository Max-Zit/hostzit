package web

import (
	"context"
	"net/http"
	"sync"
	"testing"
)

// D21: the same Idempotency-Key sent in parallel creates the customer once;
// every answer is the first one (202, same job) or 409 while it runs.
func TestIdempotencyKeyInParallel(t *testing.T) {
	e := newEnv(t)
	a := e.setupAdmin()
	setupHostingForAPI(a)
	call := apiTokenCall(t, e, a, "customers:read", "customers:write")
	in := map[string]any{"username": "paraco", "package": "pro", "email": "a@example.org", "password": "long password 1234"}
	var wg sync.WaitGroup
	var mu sync.Mutex
	jobs := map[string]bool{}
	for range 12 {
		wg.Go(func() {
			st, out := call("POST", "/api/v1/customers", in, "Idempotency-Key", "order-77")
			mu.Lock()
			defer mu.Unlock()
			switch st {
			case http.StatusAccepted:
				jobs[out["job_id"].(string)] = true
			case http.StatusConflict:
				if toJSON(out["error"]) == "" || out["error"].(map[string]any)["code"] != "idempotency_key_in_use" {
					t.Errorf("409 without the idempotency code: %v", out)
				}
			default:
				t.Errorf("answer %d %v", st, out)
			}
		})
	}
	wg.Wait()
	if len(jobs) != 1 {
		t.Fatalf("%d different jobs for one key: %v", len(jobs), jobs)
	}
	e.srv.Wait()
	if _, err := e.st.CustomerByRef(context.Background(), "paraco"); err != nil {
		t.Fatalf("customer not made: %v", err)
	}
	// after it finished: the stored answer, again and again
	st, out := call("POST", "/api/v1/customers", in, "Idempotency-Key", "order-77")
	if st != http.StatusAccepted || !jobs[out["job_id"].(string)] {
		t.Fatalf("replay: %d %v", st, out)
	}
}

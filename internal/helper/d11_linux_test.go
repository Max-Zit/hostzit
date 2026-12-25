//go:build linux

package helper

import (
	"context"
	"strings"
	"testing"
)

// D11: RunEnv hands the extra variables to the program, not to its
// arguments.
func TestRunEnvReal(t *testing.T) {
	o := &OS{}
	out, err := o.RunEnv(context.Background(), []string{"HZ_TEST_SECRET=abc"}, nil, "/bin/sh", "-c", `printf %s "$HZ_TEST_SECRET"`)
	if err != nil || string(out) != "abc" {
		t.Fatalf("%q %v", out, err)
	}
	if out, _ := o.Run(context.Background(), nil, "/bin/sh", "-c", `printf %s "$HZ_TEST_SECRET"`); strings.Contains(string(out), "abc") {
		t.Fatal("Run leaked the variable")
	}
}

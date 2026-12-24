//go:build !linux

package helper

import "errors"

// RunReadOnlyHome needs Linux mount namespaces (see rohome.go).
func RunReadOnlyHome(args []string) error {
	if _, _, err := roHomeParse(args); err != nil {
		return err
	}
	return errors.New(roHomeCmd + " needs Linux")
}

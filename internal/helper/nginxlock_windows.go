package helper

// lockFile: the helper runs on Linux only; tests on Windows need no lock.
func lockFile(string) (func(), error) { return func() {}, nil }

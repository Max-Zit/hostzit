package helper

// diskFreeFetch: not known on Windows (development only).
var diskFreeFetch = func(string) (uint64, bool) { return 0, false }

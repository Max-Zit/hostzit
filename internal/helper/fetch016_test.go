package helper

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// D4: a fetch from a backup destination checks the listed size against
// the cap and the free disk space before it writes, and never takes more
// than the listed size.
func TestRemoteFetchChecksSize(t *testing.T) {
	h, _, _, _ := newTest(t)
	listed := int64(maxFetchSize + 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("list-type") == "2" {
			fmt.Fprintf(w, "<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>bk/shop/hostzit-shop-20240101.tar.gz</Key><Size>%d</Size></Contents></ListBucketResult>", listed)
			return
		}
		t.Error("downloaded although refused:", r.URL.String())
	}))
	defer srv.Close()
	dest := RemoteDest{Type: "s3", Endpoint: srv.URL, Bucket: "b", AccessKey: "AK", SecretKey: "SK", Path: "bk"}
	fetch := func(key string) error {
		_, err := h.backupRemoteFetch(context.Background(), remoteDestArgs{Dest: dest, Account: "shop", Key: key})
		return err
	}
	if err := fetch("bk/shop/hostzit-shop-20240101.tar.gz"); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("over the cap: %v", err)
	}
	if err := fetch("bk/shop/other.tar.gz"); err == nil || !strings.Contains(err.Error(), "not at the destination") {
		t.Errorf("not listed: %v", err)
	}
	listed = 10 << 20
	old := diskFreeFetch
	diskFreeFetch = func(string) (uint64, bool) { return 100 << 20, true }
	t.Cleanup(func() { diskFreeFetch = old })
	if err := fetch("bk/shop/hostzit-shop-20240101.tar.gz"); err == nil || !strings.Contains(err.Error(), "free disk space") {
		t.Errorf("no room: %v", err)
	}
}

func TestLimitWriter(t *testing.T) {
	var b bytes.Buffer
	lw := &limitWriter{w: &b, left: 5}
	if _, err := lw.Write([]byte("abc")); err != nil {
		t.Fatal(err)
	}
	if _, err := lw.Write([]byte("def")); err == nil || !lw.over || b.String() != "abc" {
		t.Fatalf("over the limit: %v %v %q", err, lw.over, b.String())
	}
}

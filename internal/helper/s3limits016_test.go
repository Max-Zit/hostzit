package helper

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func testS3(t *testing.T, h http.HandlerFunc) *s3Store {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	st, _, err := RemoteDest{Type: "s3", Endpoint: srv.URL, Bucket: "b", AccessKey: "AK", SecretKey: "SK"}.open(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	return st.(*s3Store)
}

// D16: the S3 client refuses redirects, caps listings and ends requests
// that hang.
func TestS3Limits(t *testing.T) {
	oldPages, oldEntries, oldMeta, oldIdle := s3MaxPages, s3MaxEntries, s3MetaTimeout, s3IdleTimeout
	s3MaxPages, s3MaxEntries, s3MetaTimeout, s3IdleTimeout = 5, 7, 300*time.Millisecond, 300*time.Millisecond
	t.Cleanup(func() {
		s3MaxPages, s3MaxEntries, s3MetaTimeout, s3IdleTimeout = oldPages, oldEntries, oldMeta, oldIdle
	})
	ctx := context.Background()

	// a redirect to another host is not followed (it would carry the signature)
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("the redirect was followed")
	}))
	defer other.Close()
	st := testS3(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
	})
	if _, err := st.List(ctx, "x/"); err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Errorf("redirect: %v", err)
	}
	if err := st.Get(ctx, "x/a", &bytes.Buffer{}); err == nil {
		t.Error("redirect on download followed")
	}

	// a listing that never ends: page cap
	n := 0
	st = testS3(t, func(w http.ResponseWriter, r *http.Request) {
		n++
		fmt.Fprintf(w, "<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>t%d</NextContinuationToken></ListBucketResult>", n)
	})
	if _, err := st.List(ctx, "x/"); err == nil || !strings.Contains(err.Error(), "pages") || n != 5 {
		t.Errorf("endless listing: %v after %d pages", err, n)
	}
	// too many entries
	st = testS3(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<ListBucketResult><IsTruncated>false</IsTruncated>"))
		for i := range 8 {
			fmt.Fprintf(w, "<Contents><Key>x/%d</Key><Size>1</Size></Contents>", i)
		}
		w.Write([]byte("</ListBucketResult>"))
	})
	if _, err := st.List(ctx, "x/"); err == nil || !strings.Contains(err.Error(), "objects") {
		t.Errorf("too many entries: %v", err)
	}

	// a listing that never answers: the metadata deadline
	release := make(chan struct{})
	defer close(release)
	st = testS3(t, func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})
	start := time.Now()
	if _, err := st.List(ctx, "x/"); err == nil || time.Since(start) > 5*time.Second {
		t.Errorf("hanging listing: %v after %v", err, time.Since(start))
	}

	// a download that stops sending: the idle deadline (bytes that keep
	// coming keep it going)
	st = testS3(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "1000")
		for range 4 {
			w.Write([]byte("abcd"))
			w.(http.Flusher).Flush()
			time.Sleep(150 * time.Millisecond)
		}
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})
	var buf bytes.Buffer
	start = time.Now()
	err := st.Get(ctx, "x/a", &buf)
	if err == nil || buf.Len() != 16 || time.Since(start) > 5*time.Second {
		t.Errorf("stalled download: %v, %d bytes after %v", err, buf.Len(), time.Since(start))
	}
}

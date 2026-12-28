package sigv4

import (
	"net/http"
	"strings"
	"testing"
)

func TestResignInFlightVerified(t *testing.T) {
	phantomAK := "AKIA" + "KCG1234567890ABC"
	phantomSK := "kcgAwsSec/PhantomSecretKeyValue123456"
	realAK := "AKIA" + "IOSFODNN7EXAMPLE"
	realSK := "wJalrXUtnFEMI/" + "K7MDENG/bPxRfiCYEXAMPLEKEY"

	body := []byte(`{"hello":"s3"}`)
	req, _ := http.NewRequest("PUT", "https://mybucket.s3.us-east-1.amazonaws.com/test.json?a=1&b=2", strings.NewReader(string(body)))
	req.Host = "mybucket.s3.us-east-1.amazonaws.com"
	req.Header.Set("X-Amz-Date", "20261228T101500Z")
	signedHdrs := []string{"host", "x-amz-date"}
	req.Header.Set("Authorization", Sign(req, body, phantomAK, phantomSK, "20261228", "20261228T101500Z", "us-east-1", "s3", signedHdrs))

	// Unauthorized host must return ErrExfilBlocked
	if _, err := ResignInFlight(req, body, phantomAK, realAK, realSK, false); err != ErrExfilBlocked {
		t.Fatalf("expected ErrExfilBlocked, got %v", err)
	}

	// Authorized host must re-sign cleanly to match real AWS SigV4 signature byte-for-byte
	resigned, err := ResignInFlight(req, body, phantomAK, realAK, realSK, true)
	if err != nil || !resigned {
		t.Fatalf("ResignInFlight failed: resigned=%v err=%v", resigned, err)
	}
	want := Sign(req, body, realAK, realSK, "20261228", "20261228T101500Z", "us-east-1", "s3", signedHdrs)
	if got := req.Header.Get("Authorization"); got != want {
		t.Fatalf("re-signed SigV4 mismatch:\ngot:  %s\nwant: %s", got, want)
	}
}

package cerxplorer

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// post sends body to the parse endpoint and returns the decoded Result.
func post(t *testing.T, body string) Result {
	t.Helper()
	mux := http.NewServeMux()
	Register(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("POST", "/api/cerxplorer/parse", strings.NewReader(body)))
	var res Result
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatalf("response %q: %v", rec.Body.String(), err)
	}
	return res
}

func request(t *testing.T, input string, binary bool) string {
	t.Helper()
	b, err := json.Marshal(parseRequest{Input: input, Binary: binary})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestHandleParseSizeLimit(t *testing.T) {
	// A binary file of exactly maxInput fits after base64; one byte more does not.
	atLimit := base64.StdEncoding.EncodeToString(make([]byte, maxInput))
	if res := post(t, request(t, atLimit, true)); res.Error == errTooLarge.Error() {
		t.Errorf("binary file of maxInput bytes rejected as too large")
	}
	over := base64.StdEncoding.EncodeToString(make([]byte, maxInput+3))
	if res := post(t, request(t, over, true)); res.Error != errTooLarge.Error() {
		t.Errorf("binary over maxInput: error = %q", res.Error)
	}

	if res := post(t, request(t, strings.Repeat("A", maxInput+1), false)); res.Error != errTooLarge.Error() {
		t.Errorf("text over maxInput: error = %q", res.Error)
	}
	if res := post(t, `{"input":"`+strings.Repeat("A", maxRequest)+`"}`); res.Error != errTooLarge.Error() {
		t.Errorf("body over maxRequest: error = %q", res.Error)
	}
}

func TestHandleParse(t *testing.T) {
	c := validChain(t)
	res := post(t, request(t, c.leafPEM+c.rootPEM, false))
	if res.Error != "" || len(res.Certs) != 2 {
		t.Errorf("result = %+v", res)
	}
}

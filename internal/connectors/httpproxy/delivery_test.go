package httpproxy

import (
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
)

type failedFlush struct{ *httptest.ResponseRecorder }

func (failedFlush) FlushError() error { return errors.New("client gone") }

func TestCompleteBodyWithFailedClientFlush(t *testing.T) {
	w := failedFlush{httptest.NewRecorder()}
	err := copyFlushing(w, strings.NewReader("complete"))
	if w.Body.String() != "complete" || !errors.Is(err, ErrDelivery) || !strings.Contains(err.Error(), "downstream delivery") {
		t.Error("completed upstream and failed delivery must be distinguishable")
	}
}

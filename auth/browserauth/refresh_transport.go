package browserauth

import (
	"io"
	"net/http"
	"sync/atomic"
)

// RefreshGrantTrackingTransport lets a custom HTTP transport opt into
// tracking whether a refresh grant could have been sent. Return true only
// if the transport obtains request body data through Request.Body or
// Request.GetBody, respects their read errors, and honors cancellation
// through the request context. Transparent wrappers around http.Transport
// can opt in. The standard *http.Transport is tracked automatically.
type RefreshGrantTrackingTransport interface {
	http.RoundTripper
	SupportsRefreshGrantTracking() bool
}

type refreshGrantFailure uint8

const (
	refreshGrantUnsent refreshGrantFailure = iota + 1
	refreshGrantPossiblySent
)

const (
	refreshGrantUnread uint32 = iota
	refreshGrantReadStarted
	refreshGrantReadBlocked
)

type refreshGrantTransport struct {
	transport      http.RoundTripper
	trackGrantBody bool
	// Read after the exchange. The HTTP client can replace transport errors
	// on timeout, and the OAuth client can discard status on body-read errors.
	failure        refreshGrantFailure
	responseStatus int
}

func (t *refreshGrantTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	trackBody := t.trackGrantBody && req.Body != nil
	var state atomic.Uint32
	request := req
	if trackBody {
		request = req.Clone(req.Context())
		request.Body = refreshGrantBody{req.Body, &state}
		if req.GetBody != nil {
			// The transport can retry with a fresh body. Include those reads.
			request.GetBody = func() (io.ReadCloser, error) {
				body, err := req.GetBody()
				if err != nil {
					return nil, err
				}
				return refreshGrantBody{body, &state}, nil
			}
		}
	}
	response, err := t.transport.RoundTrip(request)
	if err == nil && response != nil {
		t.responseStatus = response.StatusCode
	} else if err != nil && trackBody {
		// Prevent a late body read before concluding no attempt sent the grant.
		if state.CompareAndSwap(refreshGrantUnread, refreshGrantReadBlocked) {
			t.failure = refreshGrantUnsent
		} else {
			t.failure = refreshGrantPossiblySent
		}
	}
	return response, err
}

// CancelRequest forwards legacy cancellation for transports without grant tracking.
func (t *refreshGrantTransport) CancelRequest(req *http.Request) {
	if t.trackGrantBody {
		// The tracked request keeps its context and may have been cloned.
		return
	}
	if legacy, ok := t.transport.(interface{ CancelRequest(*http.Request) }); ok {
		legacy.CancelRequest(req)
	}
}

func supportsRefreshGrantTracking(transport http.RoundTripper) bool {
	if _, standard := transport.(*http.Transport); standard {
		return true
	}
	tracked, ok := transport.(RefreshGrantTrackingTransport)
	return ok && tracked.SupportsRefreshGrantTracking()
}

type refreshGrantBody struct {
	io.ReadCloser
	state *atomic.Uint32
}

func (b refreshGrantBody) Read(p []byte) (int, error) {
	b.state.CompareAndSwap(refreshGrantUnread, refreshGrantReadStarted)
	if b.state.Load() == refreshGrantReadBlocked {
		return 0, io.ErrClosedPipe
	}
	return b.ReadCloser.Read(p)
}

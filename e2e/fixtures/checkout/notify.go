package main

// Compare cart's legacy.go, where the dependency is statically unreachable and
// govulncheck correctly stays quiet too. The pair covers both cases.

import (
	"time"

	"github.com/valyala/fasthttp"
)

type notifier struct {
	client   *fasthttp.Client
	endpoint string
}

func newNotifier(endpoint string) *notifier {
	return &notifier{
		client:   &fasthttp.Client{ReadTimeout: 5 * time.Second},
		endpoint: endpoint,
	}
}

//nolint:unused // deliberately unreachable in the demo; see the file comment.
func (n *notifier) notifyFailure(orderID, reason string) error {
	req := fasthttp.AcquireRequest()
	defer fasthttp.ReleaseRequest(req)
	resp := fasthttp.AcquireResponse()
	defer fasthttp.ReleaseResponse(resp)

	req.SetRequestURI(n.endpoint)
	req.Header.SetMethod(fasthttp.MethodPost)
	req.Header.Set(fasthttp.HeaderContentType, "application/json")
	req.SetBodyString(`{"order":"` + orderID + `","reason":"` + reason + `"}`)

	return n.client.DoTimeout(req, resp, 5*time.Second)
}

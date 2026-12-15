package cli

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"

	dns3l "github.com/dns3l/dns3l-go/client"
	log "github.com/sirupsen/logrus"
)

// Client creates authenticated dns3l-go API clients from the runtime configuration.
type Client struct {
	Config       *RuntimeConfig
	HTTPClient   *http.Client
	TokenFetcher *TokenFetcher
}

func NewClient(cfg *RuntimeConfig) *Client {
	httpClient := &http.Client{Timeout: cfg.Timeout}
	return &Client{
		Config:       cfg,
		HTTPClient:   httpClient,
		TokenFetcher: &TokenFetcher{Client: httpClient},
	}
}

// API returns a dns3l-go client using the configured authentication method.
// An OIDC token is fetched if required and no token has been provided.
func (c *Client) API(ctx context.Context) (dns3l.Client, error) {
	cfg := c.Config
	base, err := url.Parse(cfg.APIBaseURL)
	if err != nil {
		return nil, fmt.Errorf("parse API base URL: %w", err)
	}
	httpClient := withTransport(c.HTTPClient, func(rt http.RoundTripper) http.RoundTripper {
		return &loggingTransport{next: rt}
	})

	var api dns3l.Client
	switch {
	case cfg.NoAuth:
		api = dns3l.NewUnauthenticated(base, httpClient)
	case cfg.APIKey != "":
		api = dns3l.NewByApiKey(base, httpClient, cfg.APIKey)
	default:
		if cfg.Token == "" {
			token, err := c.TokenFetcher.Fetch(ctx, cfg)
			if err != nil {
				return nil, err
			}
			cfg.Token = token
		}
		api = dns3l.NewByOauth2AccessToken(base, httpClient, cfg.Token)
	}
	api.Raw().SetUserAgent(userAgent())
	return api, nil
}

// withTransport returns a shallow copy of client (or http.DefaultClient if nil)
// whose transport is wrapped by wrap.
func withTransport(client *http.Client, wrap func(http.RoundTripper) http.RoundTripper) *http.Client {
	if client == nil {
		client = http.DefaultClient
	}
	copied := *client
	next := copied.Transport
	if next == nil {
		next = http.DefaultTransport
	}
	copied.Transport = wrap(next)
	return &copied
}

type loggingTransport struct {
	next http.RoundTripper
}

func (t *loggingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	fields := log.Fields{"method": req.Method, "url": req.URL.String()}
	log.WithFields(fields).Debug("Sending API request")
	resp, err := t.next.RoundTrip(req)
	if err != nil {
		return nil, fmt.Errorf("send API request: %w", err)
	}
	log.WithFields(fields).WithField("status", resp.StatusCode).Debug("Received API response")
	if log.IsLevelEnabled(log.TraceLevel) && resp.Body != nil {
		resp.Body = &traceBody{ReadCloser: resp.Body}
	}
	return resp, nil
}

// traceBody logs response body chunks as they are streamed to the caller.
type traceBody struct {
	io.ReadCloser
}

func (b *traceBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if n > 0 {
		log.WithField("body", string(p[:n])).Trace("API response body")
	}
	return n, err
}

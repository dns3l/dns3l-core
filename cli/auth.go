package cli

import (
	"context"
	"fmt"
	"net/http"

	"golang.org/x/oauth2"
)

const (
	DefaultOIDCClientID = "dns3l-api-pub"
)

type TokenFetcher struct {
	Client *http.Client
}

// Fetch requests an OIDC access token using the resource owner password credentials grant.
func (f *TokenFetcher) Fetch(ctx context.Context, cfg *RuntimeConfig) (string, error) {
	if cfg.OIDCClientID == "" {
		cfg.OIDCClientID = DefaultOIDCClientID
	}
	oauthCfg := &oauth2.Config{
		ClientID:     cfg.OIDCClientID,
		ClientSecret: cfg.OIDCClientSecret,
		Endpoint: oauth2.Endpoint{
			TokenURL:  cfg.AuthURL,
			AuthStyle: oauth2.AuthStyleInHeader,
		},
		Scopes: []string{
			"openid", "profile", "email", "groups", "offline_access",
			"audience:server:client_id:" + cfg.OIDCDaemonClientID,
		},
	}
	httpClient := withTransport(f.Client, func(rt http.RoundTripper) http.RoundTripper {
		return &userAgentTransport{next: rt}
	})
	ctx = context.WithValue(ctx, oauth2.HTTPClient, httpClient)

	token, err := oauthCfg.PasswordCredentialsToken(ctx, cfg.ADUser, cfg.ADPassword)
	if err != nil {
		return "", fmt.Errorf("fetch OIDC token: %w", err)
	}

	return token.AccessToken, nil
}

type userAgentTransport struct {
	next http.RoundTripper
}

func (t *userAgentTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	req.Header.Set("User-Agent", userAgent())
	return t.next.RoundTrip(req)
}

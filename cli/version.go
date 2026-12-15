package cli

import (
	"fmt"

	appctx "github.com/dns3l/dns3l-core/context"
	dns3l "github.com/dns3l/dns3l-go/client"
)

const (
	path = "github.com/dns3l/dns3l-core"
)

// ImplementedAPIVersion is the OpenAPI specification version implemented by dns3lcli.
const ImplementedAPIVersion = "1.3.0"

func userAgent() string {
	return fmt.Sprintf("dns3lcli/%s (https://%s) %s", appctx.ServiceVersion, path, dns3l.GetDefaultUserAgent())
}

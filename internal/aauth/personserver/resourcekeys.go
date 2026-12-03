package personserver

import (
	"context"
	"crypto"
	"net/http"
	"sync"

	"github.com/lestrrat-go/jwx/v4/jwk"

	"github.com/highflame-ai/zeroid/internal/service"
	"github.com/highflame-ai/zeroid/pkg/jwks"
)

// ResourceMetadataDWK is a resource's metadata document, the dwk of its
// resource tokens (protocol draft, "Resource Metadata").
const ResourceMetadataDWK = "aauth-resource.json"

// maxResourceKeySets bounds the resources whose key sets are kept.
const maxResourceKeySets = 1024

// resourceKeys finds a resource's signing keys: its aauth-resource.json
// names its jwks_uri, discovered and fetched through the SSRF-guarded
// client (service.FetchDiscovery, then a pkg/jwks client per resource,
// which refreshes on an unknown kid at a bounded rate). Only a resource
// whose person token the agent presented is ever looked up.
//
// ponytail: past maxResourceKeySets every key set is dropped; an LRU if a
// deployment's agents reach that many resources. A resource that moves its
// jwks_uri is seen on the next drop.
type resourceKeys struct {
	client    *http.Client
	allowHTTP bool

	mu   sync.Mutex
	sets map[string]*jwks.Client
}

// keyFor returns aauth.ParseJWT's key lookup for resource: nil for a kid it
// does not publish, an error when its keys can't be read.
func (k *resourceKeys) keyFor(ctx context.Context, resource string) func(kid string) (crypto.PublicKey, error) {
	return func(kid string) (crypto.PublicKey, error) {
		set, err := k.set(ctx, resource)
		if err != nil {
			return nil, err
		}
		if err := set.EnsureLoaded(ctx); err != nil {
			return nil, err
		}
		set.RefreshIfMissing(ctx, kid)
		key, ok := set.KeySet().LookupKeyID(kid)
		if !ok {
			return nil, nil
		}
		pub, err := jwk.Export[crypto.PublicKey](key)
		if err != nil {
			return nil, nil
		}
		return pub, nil
	}
}

func (k *resourceKeys) set(ctx context.Context, resource string) (*jwks.Client, error) {
	k.mu.Lock()
	c := k.sets[resource]
	k.mu.Unlock()
	if c != nil {
		return c, nil
	}
	doc, err := service.FetchDiscovery(ctx, k.client, resource, ResourceMetadataDWK, k.allowHTTP)
	if err != nil {
		return nil, err
	}
	if c, err = jwks.New(doc.JWKSURI, jwks.WithHTTPClient(k.client)); err != nil {
		return nil, err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if kept := k.sets[resource]; kept != nil { // another request got there first
		c.Close()
		return kept, nil
	}
	if len(k.sets) >= maxResourceKeySets {
		for _, old := range k.sets {
			old.Close()
		}
		clear(k.sets)
	}
	if k.sets == nil {
		k.sets = map[string]*jwks.Client{}
	}
	k.sets[resource] = c
	return c, nil
}

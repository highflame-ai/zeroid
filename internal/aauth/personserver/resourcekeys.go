package personserver

import (
	"context"
	"crypto"
	"net/http"
	"sync"

	"github.com/rs/zerolog/log"

	"github.com/highflame-ai/zeroid/internal/aauth"
	"github.com/highflame-ai/zeroid/internal/service"
	"github.com/highflame-ai/zeroid/pkg/jwks"
)

// ResourceMetadataDWK is a resource's metadata document, the dwk of its
// resource tokens (protocol draft, "Resource Metadata").
const ResourceMetadataDWK = "aauth-resource.json"

// maxResources bounds the resources whose keys are kept.
const maxResources = 1024

// resourceKeys finds a resource's signing keys: its aauth-resource.json
// names its jwks_uri (service.FetchDiscovery), whose key set is a client of
// the same LRU cache client jwks_uris use, keyed by resource and jwks_uri,
// closed at shutdown. Both fetches go through the SSRF-guarded client. Only
// a resource whose person token the agent presented is ever looked up.
//
// ponytail: a resource's jwks_uri is discovered once and kept until
// maxResources are known, then all are discovered afresh; a TTL if
// resources move their keys' URL.
type resourceKeys struct {
	client    *http.Client
	allowHTTP bool
	sets      *service.ClientJWKSCache

	mu       sync.Mutex
	jwksURIs map[string]string // resource -> its jwks_uri
}

// keyFor returns aauth.ParseJWT's key lookup for resource: nil for a kid it
// does not publish, an error when its keys can't be read.
func (k *resourceKeys) keyFor(ctx context.Context, resource string) func(kid string) (crypto.PublicKey, error) {
	return func(kid string) (crypto.PublicKey, error) {
		uri, err := k.jwksURI(ctx, resource)
		if err != nil {
			return nil, err
		}
		set, err := k.sets.Get(resource, uri)
		if err != nil {
			return nil, err
		}
		return publishedKey(ctx, set, kid, resource)
	}
}

// publishedKey is the key with kid in set, read under AAuth's rules: nil
// for a kid set lacks, or one it publishes without a usable alg (refused as
// an unknown key, and logged), an error when set can't be read.
func publishedKey(ctx context.Context, set *jwks.Client, kid, publisher string) (crypto.PublicKey, error) {
	key, err := service.JWKSKey(ctx, set, kid)
	if key == nil {
		return nil, err
	}
	pub, err := aauth.JWKSPublicKey(key)
	if err != nil {
		log.Warn().Err(err).Str("kid", kid).Str("publisher", publisher).
			Msg("aauth: person server: refusing a published key AAuth does not allow")
		return nil, nil
	}
	return pub, nil
}

func (k *resourceKeys) jwksURI(ctx context.Context, resource string) (string, error) {
	k.mu.Lock()
	uri, ok := k.jwksURIs[resource]
	k.mu.Unlock()
	if ok {
		return uri, nil
	}
	doc, err := service.FetchDiscovery(ctx, k.client, resource, ResourceMetadataDWK, k.allowHTTP)
	if err != nil {
		return "", err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if len(k.jwksURIs) >= maxResources {
		clear(k.jwksURIs)
	}
	k.jwksURIs[resource] = doc.JWKSURI
	return doc.JWKSURI, nil
}

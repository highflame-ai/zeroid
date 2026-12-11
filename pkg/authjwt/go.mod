module github.com/highflame-ai/zeroid/pkg/authjwt

go 1.27.0

toolchain go1.27.4

require (
	github.com/highflame-ai/zeroid/pkg/jwks v1.43.0
	github.com/lestrrat-go/jwx/v4 v4.7.0
	github.com/rs/zerolog v1.35.1
	github.com/stretchr/testify v1.12.1
)

require (
	github.com/lestrrat-go/dsig v1.4.0 // indirect
	github.com/lestrrat-go/option/v3 v3.0.0-alpha1 // indirect
	github.com/mattn/go-colorable v0.1.16 // indirect
	github.com/mattn/go-isatty v0.0.24 // indirect
	go.yaml.in/yaml/v3 v3.0.6 // indirect
	golang.org/x/sys v0.50.0 // indirect
)

replace github.com/highflame-ai/zeroid/pkg/jwks => ../jwks

module github.com/go-theca/theca/bench

go 1.27.5

require (
	github.com/go-encryptions/argon2 v0.2.0
	github.com/go-encryptions/ctr v0.2.1
	github.com/go-scikit/refbench v0.4.1
	github.com/go-theca/theca v0.40.0
	golang.org/x/crypto v0.62.0
)

require (
	github.com/go-authn/harden v0.3.0 // indirect
	github.com/go-encryptions/aeskeys v0.1.0 // indirect
	github.com/go-encryptions/hmac v0.1.0 // indirect
	github.com/go-fleettools/fleettools v0.81.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
)

replace github.com/go-theca/theca => ../

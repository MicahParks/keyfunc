module github.com/MicahParks/keyfunc/v3

go 1.27.0

require (
	github.com/MicahParks/jwkset v0.12.1-0.20261208145243-3e643bc17482
	github.com/golang-jwt/jwt/v5 v5.4.1-0.20261204065531-fbcecfe98dc2
	golang.org/x/time v0.15.0
)

retract (
	[v3.3.6, v3.3.7] // Potential race condition in refresh goroutine: https://github.com/MicahParks/jwkset/pull/42
	v3.3.0 // Incorrect return type in keyfunc.Keyfunc interface
	[v3.0.0, v3.3.5] // HTTP client only overwrites and appends JWK to local cache during refresh: https://github.com/MicahParks/jwkset/issues/40
)

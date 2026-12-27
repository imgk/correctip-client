module github.com/imgk/correctip-client

go 1.27.5

require (
	github.com/quic-go/connect-ip-go v0.9.0
	github.com/quic-go/quic-go v0.67.0
	github.com/yosida95/uritemplate/v3 v3.0.2
	golang.org/x/net v0.65.0
	golang.org/x/sys v0.51.0
	golang.org/x/term v0.49.0
)

require (
	github.com/dunglas/httpsfv v1.1.1 // indirect
	github.com/quic-go/qpack v0.6.0 // indirect
	go.uber.org/mock v0.6.0 // indirect
	go.yaml.in/yaml/v3 v3.0.6 // indirect
	golang.org/x/crypto v0.61.0 // indirect
	golang.org/x/text v0.45.0 // indirect
)

// connect-ip-go with one commit on upstream's release (the fork's
// branch correctip): a session reads and writes capsules of other types.
replace github.com/quic-go/connect-ip-go => github.com/imgk/connect-ip-go v0.8.1-0.20261224002717-c57ddf226f7f

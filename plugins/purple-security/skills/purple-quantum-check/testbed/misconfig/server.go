package main

import "crypto/tls"

func cfg() *tls.Config {
	return &tls.Config{
		MaxVersion: tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{
			tls.X25519,
			tls.CurveP256,
		},
	}
}

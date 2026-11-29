package main

import "testing"

func TestParseEndpoint(t *testing.T) {
	for spec, want := range map[string]endpoint{
		"127.0.0.1:51433":        {addr: "127.0.0.1:51433"},
		":7297":                  {addr: ":7297"},
		"http://127.0.0.1:51433": {addr: "127.0.0.1:51433"},
		"http://0.0.0.0":         {addr: "0.0.0.0:7297"},
		"https://0.0.0.0:8443":   {addr: "0.0.0.0:8443", tls: true},
		"https://build.example":  {addr: "build.example:7297", tls: true},
		"https://build.example/": {addr: "build.example:7297", tls: true},
		"https://[::1]":          {addr: "[::1]:7297", tls: true},
		"https://[::1]:9000":     {addr: "[::1]:9000", tls: true},
		"https://:7297":          {addr: ":7297", tls: true},
	} {
		got, err := parseEndpoint(spec)
		if err != nil || got != want {
			t.Errorf("%s: %+v %v, want %+v", spec, got, err, want)
		}
	}
	for _, spec := range []string{"localhost", "unix:///tmp/s", "tailnet://:7297", "https://x/api", "https://root@x", "ftp://x:1"} {
		if got, err := parseEndpoint(spec); err == nil {
			t.Errorf("%s: %+v", spec, got)
		}
	}
}

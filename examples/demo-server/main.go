// Demo target for `zt-verify score` and `probe`. Run with -mode insecure|secure.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"flag"
	"log"
	"math/big"
	"net/http"
	"strings"
	"time"
)

// orders maps order ID to owning bearer token.
var orders = map[string]string{"1": "token-a", "2": "token-b"}

func bearer(r *http.Request) string {
	return strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
}

func main() {
	mode := flag.String("mode", "insecure", "insecure|secure")
	addr := flag.String("addr", "127.0.0.1:8080", "listen address")
	flag.Parse()
	secure := *mode == "secure"

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
	mux.HandleFunc("/admin", func(w http.ResponseWriter, r *http.Request) {
		if secure && bearer(r) != "token-a" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Write([]byte("admin"))
	})
	mux.HandleFunc("/orders/", func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/orders/")
		owner, ok := orders[id]
		if !ok {
			http.NotFound(w, r)
			return
		}
		if secure && bearer(r) != owner {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		w.Write([]byte("order " + id))
	})

	oidc(mux, secure)

	var h http.Handler = mux
	if secure {
		h = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hd := w.Header()
			hd.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
			hd.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
			hd.Set("X-Content-Type-Options", "nosniff")
			mux.ServeHTTP(w, r)
		})
	} else {
		h = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Server", "demo/1.0")
			w.Header().Set("Access-Control-Allow-Origin", "*")
			mux.ServeHTTP(w, r)
		})
	}

	srv := &http.Server{Addr: *addr, Handler: h, ReadHeaderTimeout: 5 * time.Second}
	if !secure {
		log.Printf("insecure demo on http://%s", *addr)
		log.Fatal(srv.ListenAndServe()) // zt-ignore: intentional
	}
	cert := selfSigned()
	srv.TLSConfig = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
	}
	log.Printf("secure demo on https://%s (self-signed; use --insecure)", *addr)
	log.Fatal(srv.ListenAndServeTLS("", ""))
}

// oidc serves a discovery document and JWKS: weak when insecure, hardened when secure.
func oidc(mux *http.ServeMux, secure bool) {
	bits := 1024
	if secure {
		bits = 2048
	}
	key, _ := rsa.GenerateKey(rand.Reader, bits)
	n := base64.RawURLEncoding.EncodeToString(key.N.Bytes())
	scheme := "http"
	if secure {
		scheme = "https"
	}
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		base := scheme + "://" + r.Host
		doc := map[string]any{
			"issuer": base, "jwks_uri": base + "/jwks", "authorization_endpoint": base + "/auth", "token_endpoint": base + "/token",
			"id_token_signing_alg_values_supported": []string{"none", "HS256"},
			"grant_types_supported":                 []string{"password", "authorization_code"},
		}
		if secure {
			doc["id_token_signing_alg_values_supported"] = []string{"RS256", "ES256"}
			doc["grant_types_supported"] = []string{"authorization_code", "refresh_token"}
			doc["code_challenge_methods_supported"] = []string{"S256"}
			doc["dpop_signing_alg_values_supported"] = []string{"ES256"}
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(doc)
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]any{{"kty": "RSA", "kid": "demo", "alg": "RS256", "n": n, "e": "AQAB"}}})
	})
}

func selfSigned() tls.Certificate {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	t := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(24 * time.Hour),
		DNSNames: []string{"localhost"}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, _ := x509.CreateCertificate(rand.Reader, t, t, &k.PublicKey, k)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}

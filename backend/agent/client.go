package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"time"
)

const version = "0.3.0"

// Client talks to the SEER server. It sends only the device key,
// over TLS, and never logs it.
type Client struct {
	base   string
	key    string
	http   *http.Client
	maxErr int
}

type Response struct {
	Status     int
	Body       []byte
	RetryAfter time.Duration
}

func NewClient(cfg *Config) (*Client, error) {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}

	if cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, fmt.Errorf("cannot read ca_file %s: %w", cfg.CAFile, err)
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("ca_file %s contains no certificate", cfg.CAFile)
		}
	}

	transport := &http.Transport{
		TLSClientConfig:       &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		ResponseHeaderTimeout: 30 * time.Second,
		IdleConnTimeout:       60 * time.Second,
	}

	return &Client{
		base: cfg.ServerURL,
		key:  cfg.APIKey,
		http: &http.Client{
			Transport: transport,
			Timeout:   60 * time.Second,
			// Never follow redirects: the device key must not be sent
			// anywhere the administrator did not configure.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// PostJSON sends one request. Network failures come back as err; any
// HTTP answer, including errors, comes back as a Response.
func (c *Client) PostJSON(ctx context.Context, path string, payload any) (*Response, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}

	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}

	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-SEER-API-Key", c.key)
	request.Header.Set("User-Agent", "seer-agent/"+version)

	response, err := c.http.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()

	answer, _ := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	result := &Response{Status: response.StatusCode, Body: answer}

	if seconds, err := strconv.Atoi(response.Header.Get("Retry-After")); err == nil && seconds > 0 {
		result.RetryAfter = time.Duration(seconds) * time.Second
	}

	return result, nil
}

// detail pulls the server's message out of an error answer.
func detail(response *Response) string {
	var parsed struct {
		Detail any `json:"detail"`
	}

	if json.Unmarshal(response.Body, &parsed) == nil && parsed.Detail != nil {
		return fmt.Sprintf("%v", parsed.Detail)
	}

	text := string(response.Body)
	if len(text) > 200 {
		text = text[:200]
	}
	return text
}

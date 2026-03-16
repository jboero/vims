// Package vimsctl provides a Go client library for VMs to interact with VIMS.
package vimsctl

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

const (
	DefaultEndpoint  = "http://169.254.169.254"
	BIOSUUIDPath     = "/sys/class/dmi/id/product_uuid"
)

// Client is a VIMS API client.
type Client struct {
	Endpoint   string
	HTTPClient *http.Client
}

// New creates a VIMS client. It tries to discover the endpoint automatically.
func New(endpoint string) *Client {
	if endpoint == "" {
		endpoint = DefaultEndpoint
	}
	return &Client{
		Endpoint: strings.TrimRight(endpoint, "/"),
		HTTPClient: &http.Client{Timeout: 10 * time.Second},
	}
}

// Identity fetches the full identity response.
func (c *Client) Identity(ctx context.Context) (map[string]interface{}, error) {
	return c.getJSON(ctx, "/v1/identity")
}

// Metadata fetches VM metadata only.
func (c *Client) Metadata(ctx context.Context) (map[string]interface{}, error) {
	return c.getJSON(ctx, "/v1/identity/metadata")
}

// Token fetches only the JWT identity token.
func (c *Client) Token(ctx context.Context) (map[string]interface{}, error) {
	return c.getJSON(ctx, "/v1/identity/token")
}

// AttestBIOSUUID performs the full BIOS UUID challenge-response flow.
// It reads the local BIOS UUID, requests a challenge, computes HMAC, and verifies.
func (c *Client) AttestBIOSUUID(ctx context.Context, hmacKey []byte) (map[string]interface{}, error) {
	uuid, err := readBIOSUUID()
	if err != nil {
		return nil, fmt.Errorf("reading BIOS UUID: %w", err)
	}

	// Step 1: Get challenge (POST with empty body triggers challenge issuance)
	challenge, err := c.postJSON(ctx, "/v1/attest/bios-uuid", "{}")
	if err != nil {
		return nil, fmt.Errorf("requesting challenge: %w", err)
	}

	nonce, ok := challenge["nonce"].(string)
	if !ok {
		return nil, fmt.Errorf("invalid challenge response")
	}

	// Step 2: Compute HMAC(nonce, uuid)
	mac := hmac.New(sha256.New, hmacKey)
	mac.Write([]byte(nonce))
	mac.Write([]byte(uuid))
	response := hex.EncodeToString(mac.Sum(nil))

	// Step 3: Submit response
	body := fmt.Sprintf(`{"nonce":"%s","response":"%s"}`, nonce, response)
	return c.postJSON(ctx, "/v1/attest/bios-uuid", body)
}

func (c *Client) getJSON(ctx context.Context, path string) (map[string]interface{}, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", c.Endpoint+path, nil)
	if err != nil {
		return nil, err
	}
	return c.doJSON(req)
}

func (c *Client) postJSON(ctx context.Context, path, body string) (map[string]interface{}, error) {
	req, err := http.NewRequestWithContext(ctx, "POST", c.Endpoint+path, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	return c.doJSON(req)
}

func (c *Client) doJSON(req *http.Request) (map[string]interface{}, error) {
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(data))
	}
	var result map[string]interface{}
	if err := json.Unmarshal(data, &result); err != nil {
		return nil, err
	}
	return result, nil
}

func readBIOSUUID() (string, error) {
	data, err := os.ReadFile(BIOSUUIDPath)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}

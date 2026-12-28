package app

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"

	"golang.org/x/crypto/acme"
)

// errACMEAlreadyReplaced marks a newOrder refusal because the CA has already
// recorded the predecessor certificate as replaced by an earlier order.
var errACMEAlreadyReplaced = errors.New("certificate already replaced")

type acmeOrderIdentifier struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

type acmeOrderRequest struct {
	Identifiers []acmeOrderIdentifier `json:"identifiers"`
	Replaces    string                `json:"replaces,omitempty"`
}

type acmeOrderResponse struct {
	Status         string   `json:"status"`
	Authorizations []string `json:"authorizations"`
	Finalize       string   `json:"finalize"`
}

type acmeProblem struct {
	Type   string `json:"type"`
	Detail string `json:"detail"`
}

// acmeOrderInput carries what order creation needs: the client and its
// account identity, the requested identifiers and an optional predecessor.
type acmeOrderInput struct {
	Client      *acme.Client
	Key         crypto.Signer
	KID         string
	Hosts       []string
	Predecessor string
}

// orderForCertificate creates the issuance order. When the CA advertises ARI
// and this certificate has a predecessor chain, the order names the
// certificate it replaces (RFC 9773 section 5); a CA that answers
// alreadyReplaced gets a plain order instead.
func orderForCertificate(ctx context.Context, in acmeOrderInput) (*acme.Order, error) {
	replaces := ""
	if in.Predecessor != "" {
		links, err := fetchACMEDirectoryLinks(ctx, in.Client.HTTPClient, in.Client.DirectoryURL)
		if err == nil && links.RenewalInfo != "" {
			replaces = in.Predecessor
		}
	}
	if replaces == "" {
		return in.Client.AuthorizeOrder(ctx, acme.DomainIDs(in.Hosts...))
	}
	order, err := createACMEOrder(ctx, acmeOrderInput{Client: in.Client, Key: in.Key, KID: in.KID, Hosts: in.Hosts, Predecessor: replaces})
	if errors.Is(err, errACMEAlreadyReplaced) {
		return in.Client.AuthorizeOrder(ctx, acme.DomainIDs(in.Hosts...))
	}
	return order, err
}

// createACMEOrder posts a newOrder request carrying the replaces field the
// ACME client library cannot send, then returns the order through the same
// client so the rest of the issuance flow is unchanged.
func createACMEOrder(ctx context.Context, in acmeOrderInput) (*acme.Order, error) {
	directory, err := in.Client.Discover(ctx)
	if err != nil {
		return nil, err
	}
	nonce, err := acmeNonce(ctx, in.Client.HTTPClient, directory.NonceURL)
	if err != nil {
		return nil, err
	}
	body, err := acmeSignedOrder(acmeOrderSigning{Key: in.Key, KID: in.KID, Nonce: nonce, URL: directory.OrderURL, Predecessor: in.Predecessor}, in.Hosts)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, directory.OrderURL, strings.NewReader(string(body)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/jose+json")
	resp, err := in.Client.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return parseACMEOrderResponse(resp)
}

func parseACMEOrderResponse(resp *http.Response) (*acme.Order, error) {
	raw, err := io.ReadAll(io.LimitReader(resp.Body, ariBodyLimit))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusCreated {
		return nil, acmeProblemError(resp.StatusCode, raw)
	}
	var parsed acmeOrderResponse
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, fmt.Errorf("decode ACME order: %w", err)
	}
	order := &acme.Order{URI: resp.Header.Get("Location"), Status: parsed.Status, AuthzURLs: parsed.Authorizations, FinalizeURL: parsed.Finalize}
	if order.URI == "" || order.FinalizeURL == "" {
		return nil, errors.New("ACME order response is missing its location or finalize URL")
	}
	return order, nil
}

func acmeProblemError(status int, body []byte) error {
	var problem acmeProblem
	if err := json.Unmarshal(body, &problem); err != nil {
		problem = acmeProblem{}
	}
	problemErr := &acme.Error{StatusCode: status, ProblemType: problem.Type, Detail: problem.Detail}
	if status == http.StatusConflict && strings.HasSuffix(problem.Type, ":alreadyReplaced") {
		return fmt.Errorf("%w: %w", errACMEAlreadyReplaced, problemErr)
	}
	return problemErr
}

func acmeNonce(ctx context.Context, client *http.Client, nonceURL string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, nonceURL, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	nonce := resp.Header.Get("Replay-Nonce")
	if nonce == "" {
		return "", fmt.Errorf("ACME nonce endpoint answered HTTP %d without a Replay-Nonce", resp.StatusCode)
	}
	return nonce, nil
}

// acmeOrderSigning holds the protected-header values and payload inputs for
// one signed newOrder request.
type acmeOrderSigning struct {
	Key         crypto.Signer
	KID         string
	Nonce       string
	URL         string
	Predecessor string
}

func acmeSignedOrder(signing acmeOrderSigning, hosts []string) ([]byte, error) {
	identifiers := make([]acmeOrderIdentifier, 0, len(hosts))
	for _, host := range hosts {
		identifiers = append(identifiers, acmeOrderIdentifier{Type: "dns", Value: host})
	}
	payload, err := json.Marshal(acmeOrderRequest{Identifiers: identifiers, Replaces: signing.Predecessor})
	if err != nil {
		return nil, err
	}
	alg, err := acmeKeyAlgorithm(signing.Key)
	if err != nil {
		return nil, err
	}
	protected, err := json.Marshal(map[string]string{"alg": alg, "kid": signing.KID, "nonce": signing.Nonce, "url": signing.URL})
	if err != nil {
		return nil, err
	}
	encodedProtected := base64.RawURLEncoding.EncodeToString(protected)
	encodedPayload := base64.RawURLEncoding.EncodeToString(payload)
	signature, err := acmeSignature(signing.Key, alg, []byte(encodedProtected+"."+encodedPayload))
	if err != nil {
		return nil, err
	}
	return json.Marshal(struct {
		Protected string `json:"protected"`
		Payload   string `json:"payload"`
		Signature string `json:"signature"`
	}{Protected: encodedProtected, Payload: encodedPayload, Signature: base64.RawURLEncoding.EncodeToString(signature)})
}

func acmeKeyAlgorithm(key crypto.Signer) (string, error) {
	switch typed := key.(type) {
	case *ecdsa.PrivateKey:
		switch typed.Curve {
		case elliptic.P256():
			return "ES256", nil
		case elliptic.P384():
			return "ES384", nil
		case elliptic.P521():
			return "ES512", nil
		}
		return "", errors.New("unsupported ECDSA curve for ACME account key")
	case *rsa.PrivateKey:
		if typed.N.BitLen() < 2048 {
			return "", errors.New("ACME account RSA key is too small")
		}
		return "RS256", nil
	default:
		return "", errors.New("unsupported ACME account key type")
	}
}

func acmeSignature(key crypto.Signer, alg string, input []byte) ([]byte, error) {
	if alg == "RS256" {
		rsaKey, ok := key.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("ACME signing key does not match the algorithm")
		}
		digest := sha256.Sum256(input)
		return rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, digest[:])
	}
	ecKey, ok := key.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("ACME signing key does not match the algorithm")
	}
	digest, err := acmeDigest(alg, input)
	if err != nil {
		return nil, err
	}
	der, err := ecdsa.SignASN1(rand.Reader, ecKey, digest)
	if err != nil {
		return nil, err
	}
	var parsed struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(der, &parsed); err != nil {
		return nil, err
	}
	size := (ecKey.Curve.Params().BitSize + 7) / 8
	out := make([]byte, 2*size)
	parsed.R.FillBytes(out[:size])
	parsed.S.FillBytes(out[size:])
	return out, nil
}

func acmeDigest(alg string, input []byte) ([]byte, error) {
	switch alg {
	case "ES256":
		sum := sha256.Sum256(input)
		return sum[:], nil
	case "ES384":
		sum := sha512.Sum384(input)
		return sum[:], nil
	case "ES512":
		sum := sha512.Sum512(input)
		return sum[:], nil
	default:
		return nil, errors.New("unsupported ACME signature algorithm")
	}
}

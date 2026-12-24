package core

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"regexp"
	"strings"

	klog "github.com/keeper-security/secrets-manager-go/core/logger"
)

// Federated (OIDC) clients.
//
// A configuration whose authType is "oauth" belongs to a federated client. It has a clientId and an
// appKey but no private key. Instead of signing each request, the SDK sends an OIDC token issued by
// the identity provider that the Keeper administrator bound to the client (for example GitHub
// Actions or a Kubernetes ServiceAccount). The token is encrypted with the request's transmission
// key and sent as "Authorization: EncryptedBearer <base64>". It is never sent in the clear.

const (
	// AuthTypeOidc is the authType value that marks a federated (OIDC) configuration.
	AuthTypeOidc = "oauth"

	// EnvOidcTokenFile names a file that holds the OIDC token. The SDK reads it before every
	// request, so a token that the platform rotates in place (a Kubernetes projected
	// ServiceAccount token, for example) is picked up on the next request.
	EnvOidcTokenFile = "KSM_OIDC_TOKEN_FILE"
	// EnvOidcToken holds the OIDC token itself. It is read only when KSM_OIDC_TOKEN_FILE is not set.
	EnvOidcToken = "KSM_OIDC_TOKEN"

	// OidcTokenMaxLength is the largest token the SDK sends, in characters. The Keeper backend
	// rejects longer tokens.
	OidcTokenMaxLength = 16384

	oidcTokenRule = "three base64url parts, at most 16384 characters"

	oidcSourceFunc    = "ClientOptions.OidcTokenFunc"
	oidcSourceOption  = "ClientOptions.OidcToken"
	oidcSourceEnvFile = EnvOidcTokenFile
	oidcSourceEnv     = EnvOidcToken
)

var oidcTokenShape = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)

// ErrOidcNoTokenSource is returned (wrapped) when a request needs an OIDC token and none of the
// token sources is configured.
var ErrOidcNoTokenSource = errors.New("no OIDC token source is configured: set ClientOptions.OidcToken or ClientOptions.OidcTokenFunc, or set " + EnvOidcTokenFile + " or " + EnvOidcToken)

// isOidcConfig reports whether the configuration belongs to a federated (OIDC) client. Only the
// exact value "oauth" counts. A case or whitespace variant is an error, so the SDK never signs a
// request for a mistyped federated configuration.
func isOidcConfig(config IKeyValueStorage) (bool, error) {
	if config == nil {
		return false, nil
	}
	authType := config.Get(KEY_AUTH_TYPE)
	if authType == AuthTypeOidc {
		return true, nil
	}
	if strings.ToLower(strings.TrimSpace(authType)) == AuthTypeOidc {
		return false, errors.New("the authType in the configuration must be 'oauth' in lowercase, with no spaces")
	}
	return false, nil
}

// IsOidcConfig reports whether the client uses a federated (OIDC) configuration.
func (c *SecretsManager) IsOidcConfig() bool {
	oidc, err := isOidcConfig(c.Config)
	return err == nil && oidc
}

// validateOidcConfig checks a federated configuration before the SDK uses it.
func validateOidcConfig(config IKeyValueStorage) error {
	if strings.TrimSpace(config.Get(KEY_CLIENT_ID)) == "" {
		return errors.New("the OIDC configuration is missing clientId")
	}
	if strings.TrimSpace(config.Get(KEY_APP_KEY)) == "" {
		return errors.New("the OIDC configuration is missing appKey")
	}
	return nil
}

// checkOidcToken trims the token and checks that it is a compact signed JWT.
func checkOidcToken(token, source string) (string, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return "", fmt.Errorf("the OIDC token from %s is empty", source)
	}
	if len(token) > OidcTokenMaxLength || !oidcTokenShape.MatchString(token) {
		return "", fmt.Errorf("the OIDC token from %s is not a signed JWT (%s)", source, oidcTokenRule)
	}
	return token, nil
}

// readOidcTokenFile reads the token file named by KSM_OIDC_TOKEN_FILE. The file must be a regular
// file of at most OidcTokenMaxLength bytes, including any line end. Symbolic links are followed (a
// Kubernetes projected token is a link into the volume's current data directory). Errors never
// contain the path or the file content.
func readOidcTokenFile(path string) (string, error) {
	describe := func(err error) string {
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return "does not exist"
		case errors.Is(err, fs.ErrPermission):
			return "cannot be read: permission denied"
		default:
			return "cannot be read"
		}
	}
	// Check the path before opening it: opening a FIFO for reading would block.
	info, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("the file named by %s %s", EnvOidcTokenFile, describe(err))
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("the file named by %s is not a regular file", EnvOidcTokenFile)
	}
	if info.Size() > OidcTokenMaxLength {
		return "", fmt.Errorf("the file named by %s is larger than %d bytes", EnvOidcTokenFile, OidcTokenMaxLength)
	}
	// Open without blocking (O_NONBLOCK on Unix), in case the path was replaced with a FIFO
	// after the check above.
	f, err := openNoBlock(path)
	if err != nil {
		return "", fmt.Errorf("the file named by %s %s", EnvOidcTokenFile, describe(err))
	}
	defer f.Close()
	// Check the open file again: the path can change between the two checks.
	if info, err = f.Stat(); err != nil || !info.Mode().IsRegular() {
		return "", fmt.Errorf("the file named by %s is not a regular file", EnvOidcTokenFile)
	}
	data, err := io.ReadAll(io.LimitReader(f, OidcTokenMaxLength+1))
	if err != nil {
		return "", fmt.Errorf("the file named by %s cannot be read", EnvOidcTokenFile)
	}
	if len(data) > OidcTokenMaxLength {
		return "", fmt.Errorf("the file named by %s is larger than %d bytes", EnvOidcTokenFile, OidcTokenMaxLength)
	}
	return string(data), nil
}

// resolveOidcToken returns the token for one request attempt and names its source. The order is:
// ClientOptions.OidcTokenFunc, ClientOptions.OidcToken, then the file named by KSM_OIDC_TOKEN_FILE,
// then KSM_OIDC_TOKEN. It runs for every attempt, so a rotated token is never reused. When
// KSM_OIDC_TOKEN_FILE is set but the file cannot be used, the SDK does not fall back to
// KSM_OIDC_TOKEN.
func (c *SecretsManager) resolveOidcToken() (token, source string, err error) {
	switch {
	case c.oidcTokenFunc != nil:
		source = oidcSourceFunc
		if token, err = c.oidcTokenFunc(); err != nil {
			return "", source, fmt.Errorf("the %s callback failed: %w", source, err)
		}
	case strings.TrimSpace(c.oidcToken) != "":
		source = oidcSourceOption
		token = c.oidcToken
	case strings.TrimSpace(os.Getenv(EnvOidcTokenFile)) != "":
		source = oidcSourceEnvFile
		if token, err = readOidcTokenFile(strings.TrimSpace(os.Getenv(EnvOidcTokenFile))); err != nil {
			return "", source, err
		}
	case strings.TrimSpace(os.Getenv(EnvOidcToken)) != "":
		source = oidcSourceEnv
		token = os.Getenv(EnvOidcToken)
	default:
		return "", "", ErrOidcNoTokenSource
	}
	token, err = checkOidcToken(token, source)
	return token, source, err
}

// OidcRequestError is returned (wrapped) when the Keeper server rejects a request that carried an
// OIDC token. It wraps the server's *KeeperHTTPError, so errors.As still finds that error and its
// status code. The message names the token source and never contains the token.
type OidcRequestError struct {
	// TokenSource names where the SDK read the token: an option, the callback, or an
	// environment variable.
	TokenSource string
	// Err is the server's reply.
	Err *KeeperHTTPError
}

func (e *OidcRequestError) Error() string {
	if e.Err == nil {
		return "the server rejected the OIDC request. The SDK sent the token from " + e.TokenSource
	}
	detail := e.Err.ResultCode
	if detail == "" {
		detail = "no error code"
	}
	msg := fmt.Sprintf("the server rejected the OIDC request (HTTP %d, %s)", e.Err.StatusCode, detail)
	if e.Err.Message != "" {
		msg += ": " + e.Err.Message
	}
	msg += ". The SDK sent the token from " + e.TokenSource
	hint := oidcErrorHint(e.Err.Message)
	if hint == "" && e.Err.StatusCode == 400 && e.Err.ResultCode == "" {
		hint = "A 400 reply without a Keeper error code can mean the request headers are too large; check the OIDC token's size"
	}
	if hint != "" {
		msg += ". " + hint
	}
	return msg
}

func (e *OidcRequestError) Unwrap() error {
	if e.Err == nil {
		return nil
	}
	return e.Err
}

func oidcErrorHint(message string) string {
	switch message {
	case "Token is invalid":
		return "Check the token's issuer, subject, audience (https://<Keeper host>) and expiry against the federated client"
	case "Unable to verify token":
		return "Keeper could not fetch the issuer's signing keys (OIDC discovery or JWKS URI) over public HTTPS"
	case "Federated authentication is not available":
		return "Federated authentication is not enabled on this Keeper server"
	case "Federated authentication is only allowed for general clients", "Secrets Manager access is not allowed for this client",
		"Vault session is not available for this client":
		return "Check the federated client settings with your Keeper administrator"
	}
	return ""
}

// warnOidcOwnerKey logs one warning for a federated configuration without appOwnerPublicKey.
func (c *SecretsManager) warnOidcOwnerKey() {
	if c.oidcOwnerKeyWarned || strings.TrimSpace(c.Config.Get(KEY_OWNER_PUBLIC_KEY)) != "" {
		return
	}
	c.oidcOwnerKeyWarned = true
	klog.Warning("WARNING: The OIDC configuration has no appOwnerPublicKey. Reads work, but creating records in classic shared folders and uploading files will fail.")
}

// unsavedServerKeyId holds a server key id that a key rotation could not save to the configuration
// (a federated configuration mounted read-only, for example). It applies only while the stored id
// is still the one that the failed save left behind.
type unsavedServerKeyId struct {
	stored  string
	rotated string
}

// serverPublicKeyId returns the key id for the next request.
func (c *SecretsManager) serverPublicKeyId() string {
	stored := strings.TrimSpace(c.Config.Get(KEY_SERVER_PUBLIC_KEY_ID))
	c.mu.Lock()
	unsaved := c.unsavedKeyId
	c.mu.Unlock()
	if unsaved != nil && unsaved.stored == stored {
		return unsaved.rotated
	}
	if _, known := keeperServerPublicKeys[stored]; !known && stored != "" && c.IsOidcConfig() {
		// An id this SDK doesn't know (written by a newer SDK, say) can't make a transmission key.
		// Use the default in memory; the server answers with the id it wants.
		return defaultKeeperServerPublicKeyId
	}
	if stored == "" {
		// A federated configuration may be read-only, so the default is not written back: a write
		// to a mounted Secret would fail and log an error on every request.
		if !c.IsOidcConfig() {
			c.Config.Set(KEY_SERVER_PUBLIC_KEY_ID, defaultKeeperServerPublicKeyId)
		}
		return defaultKeeperServerPublicKeyId
	}
	return stored
}

// Package core is the Keeper Secrets Manager Go SDK, providing zero-knowledge
// access to secrets stored in Keeper vaults.
//
// Secrets are encrypted and decrypted entirely client-side; the SDK never
// transmits plaintext credentials. Use [NewSecretsManager] to create a client,
// then call [SecretsManager.GetSecrets] to retrieve records.
//
// # Quick Start
//
//	sm := ksm.NewSecretsManager(&ksm.ClientOptions{
//	    Token:  "US:ONE_TIME_TOKEN",
//	    Config: ksm.NewFileKeyValueStorage("ksm-config.json"),
//	})
//	records, err := sm.GetSecrets([]string{})
//
// For full documentation see https://docs.keeper.io/secrets-manager/secrets-manager/developer-sdk-library/golang-sdk
package core

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	klog "github.com/keeper-security/secrets-manager-go/core/logger"
)

const (
	secretsManagerNotationPrefix   string = "keeper"
	defaultKeeperServerPublicKeyId string = "10"
)

type ClientOptions struct {
	// Token specifies a One-Time Access Token used
	// to generate the configuration to use with core.SecretsManager client
	Token string

	// InsecureSkipVerify controls whether the client verifies
	// server's certificate chain and host name
	InsecureSkipVerify bool

	// Config specifies either one of the built-in IKeyValueStorage interfaces or a custom one
	Config IKeyValueStorage

	// LogLevel overrides the default log level for the logger
	LogLevel klog.LogLevel

	// Deprecated: Use Token instead. If both are set, hostname from the token takes priority.
	Hostname string

	// ProxyUrl specifies the URL of the proxy to use
	ProxyUrl string

	// OidcToken is the OIDC token for a federated configuration (authType "oauth"). Use it for a
	// token that outlives the client. For a short-lived or rotated token use OidcTokenFunc or
	// KSM_OIDC_TOKEN_FILE instead. It is ignored for other configurations.
	OidcToken string

	// OidcTokenFunc returns the OIDC token for a federated configuration (authType "oauth"). The
	// SDK calls it before every request attempt, including retries, so it can return a fresh
	// token each time. It is ignored for other configurations. Set OidcToken or OidcTokenFunc,
	// not both. When neither is set, the SDK reads the file named by KSM_OIDC_TOKEN_FILE before
	// every request, then falls back to KSM_OIDC_TOKEN.
	OidcTokenFunc func() (string, error)
}

type SecretsManager struct {
	Token          string
	Hostname       string
	VerifySslCerts bool
	Config         IKeyValueStorage
	context        **Context
	cache          ICache
	ProxyUrl       string

	mu                 sync.Mutex // guards unsavedKeyId and unsavedKeyIdWarned
	oidcToken          string
	oidcTokenFunc      func() (string, error)
	oidcOwnerKeyWarned bool
	unsavedKeyId       *unsavedServerKeyId
	unsavedKeyIdWarned bool
}

// NewSecretsManager returns new *SecretsManager initialized with the options provided.
// If the configuration file cannot be initialized or parsed returns nil
func NewSecretsManager(options *ClientOptions, arg ...interface{}) *SecretsManager {
	// set default values
	sm := &SecretsManager{
		VerifySslCerts: true,
	}

	// context used in tests only
	if len(arg) > 0 {
		if ctx, ok := arg[0].(**Context); ok && ctx != nil {
			sm.context = ctx
		}
	}

	// If the config is not defined and the KSM_CONFIG env var exists,
	// get the config from the env var.
	if options != nil && options.Config != nil {
		sm.Config = options.Config
	}
	ksmConfig := strings.TrimSpace(os.Getenv("KSM_CONFIG"))
	if sm.Config == nil && ksmConfig != "" {
		sm.Config = NewMemoryKeyValueStorage(ksmConfig)
		klog.Warning("Config initialised from env var KSM_CONFIG")
	} else if options != nil && strings.TrimSpace(options.Token) != "" {
		token := strings.TrimSpace(options.Token)
		hostname := strings.TrimSpace(options.Hostname)
		if tokenParts := strings.Split(token, ":"); len(tokenParts) == 1 {
			// token in legacy format without hostname prefix
			if hostname == "" {
				klog.Error("The hostname must be present in the token or provided as a parameter")
				return nil
			}
			sm.Token = token
			sm.Hostname = hostname
		} else {
			tokenPart0 := strings.TrimSpace(tokenParts[0])
			tokenPart1 := strings.TrimSpace(tokenParts[1])
			if len(tokenParts) != 2 || tokenPart0 == "" || tokenPart1 == "" {
				klog.Warning("Expected token format 'Host:Base64Key', ex. US:ONE_TIME_TOKEN_BASE64 - got " + token)
			}
			if tokenHost, found := keeperServers[strings.ToUpper(tokenPart0)]; found {
				// token contains abbreviation: ex. "US:ONE_TIME_TOKEN"
				if hostname != "" && hostname != tokenHost {
					klog.Warning(fmt.Sprintf("Replacing hostname '%s' with token based hostname '%s'", hostname, tokenHost))
				}
				sm.Hostname = tokenHost
			} else {
				// token contains url prefix: ex. "ksm.company.com:ONE_TIME_TOKEN"
				if hostname != "" && hostname != tokenPart0 {
					klog.Warning(fmt.Sprintf("Replacing hostname '%s' with token based hostname '%s'", hostname, tokenPart0))
				}
				sm.Hostname = tokenPart0
			}
			sm.Token = tokenPart1
		}
	}

	// Init the log, set log level
	if options != nil && options.LogLevel > 0 {
		klog.SetLogLevel(options.LogLevel)
	}

	if options != nil && options.InsecureSkipVerify {
		sm.VerifySslCerts = false
	}
	// Accept the env var KSM_SKIP_VERIFY
	if ksv := strings.TrimSpace(os.Getenv("KSM_SKIP_VERIFY")); ksv != "" {
		if ksvBool, err := StrToBool(ksv); err == nil {
			// We need to flip the value of KSM_SKIP_VERIFY, if true, we want VerifySslCerts to be false.
			sm.VerifySslCerts = !ksvBool
		} else {
			klog.Error("error parsing boolean value from KSM_SKIP_VERIFY=" + ksv)
		}
	}

	if sm.Config == nil {
		sm.Config = NewFileKeyValueStorage()
	}

	// A federated configuration can't redeem a one-time token. Refuse it before writing anything
	// (the token or the hostname) into that configuration.
	if oidc, _ := isOidcConfig(sm.Config); oidc && strings.TrimSpace(sm.Token) != "" {
		klog.Error("a one-time access token cannot be used with a federated (authType 'oauth') configuration")
		return nil
	}

	// If the hostname or client key are set in the args, make sure they make their way into the config.
	// They will override what is already in the config if they exist.
	if cKey := strings.TrimSpace(sm.Token); cKey != "" {
		sm.Config.Set(KEY_CLIENT_KEY, cKey)
	}
	if srv := strings.TrimSpace(sm.Hostname); srv != "" {
		sm.Config.Set(KEY_HOSTNAME, srv)
	}

	// Make sure our public key id is set and pointing an existing key. A federated configuration
	// without one uses the default in memory (it may be read-only); see serverPublicKeyId.
	pkid := strings.TrimSpace(sm.Config.Get(KEY_SERVER_PUBLIC_KEY_ID))
	if _, known := keeperServerPublicKeys[pkid]; !known && sm.IsOidcConfig() {
		klog.Debug("Federated configuration has no usable server public key id; using the default in memory: " + defaultKeeperServerPublicKeyId)
	} else if pkid == "" {
		klog.Debug("Setting public key id to the default: " + defaultKeeperServerPublicKeyId)
		sm.Config.Set(KEY_SERVER_PUBLIC_KEY_ID, defaultKeeperServerPublicKeyId)
	} else if _, found := keeperServerPublicKeys[pkid]; !found {
		klog.Debug(fmt.Sprintf("Public key id %s does not exists, set to default: %s", pkid, defaultKeeperServerPublicKeyId))
		sm.Config.Set(KEY_SERVER_PUBLIC_KEY_ID, defaultKeeperServerPublicKeyId)
	}

	if options != nil && options.ProxyUrl != "" {
		sm.ProxyUrl = options.ProxyUrl
	}

	if err := sm.initOidc(options); err != nil {
		klog.Error(err.Error())
		return nil
	}

	if err := sm.init(); err != nil {
		klog.Error(err.Error())
		return nil
	}
	return sm
}

// initOidc checks a federated (OIDC) configuration and copies the token options. It runs before
// init(), so a federated configuration never reaches the one-time token or key generation path.
func (c *SecretsManager) initOidc(options *ClientOptions) error {
	oidc, err := isOidcConfig(c.Config)
	if err != nil {
		return err
	}
	hasTokenOption := options != nil && (options.OidcTokenFunc != nil || strings.TrimSpace(options.OidcToken) != "")
	if !oidc {
		if hasTokenOption {
			klog.Warning("An OIDC token option is set, but the configuration is not a federated (authType 'oauth') configuration. The SDK ignores the token and signs requests.")
		}
		return nil
	}
	if options != nil && options.OidcTokenFunc != nil && strings.TrimSpace(options.OidcToken) != "" {
		return errors.New("set ClientOptions.OidcToken or ClientOptions.OidcTokenFunc, not both")
	}
	if strings.TrimSpace(c.Token) != "" {
		return errors.New("a one-time access token cannot be used with a federated (authType 'oauth') configuration")
	}
	if err := validateOidcConfig(c.Config); err != nil {
		return err
	}
	if options != nil {
		c.oidcToken = options.OidcToken
		c.oidcTokenFunc = options.OidcTokenFunc
	}
	c.warnOidcOwnerKey()
	return nil
}

func (c *SecretsManager) NotationPrefix() string {
	return secretsManagerNotationPrefix
}

func (c *SecretsManager) DefaultKeeperServerPublicKeyId() string {
	return defaultKeeperServerPublicKeyId
}

func (c *SecretsManager) SetCache(cache ICache) {
	c.cache = cache
}

func (c *SecretsManager) init() error {
	if !c.VerifySslCerts {
		klog.Warning("WARNING: Running without SSL cert verification. " +
			"Set 'SecretsManager.VerifySslCerts = True' or set 'KSM_SKIP_VERIFY=FALSE' " +
			"to enable verification.")
	}

	clientId := strings.TrimSpace(c.Config.Get(KEY_CLIENT_ID))

	unboundToken := false
	if strings.TrimSpace(c.Token) != "" {
		unboundToken = true
		if clientId != "" { // config is initialized
			clientKey := c.Token
			clientKeyBytes := UrlSafeStrToBytes(clientKey)
			tokenClientId := Base64HmacFromString(clientKeyBytes, clientIdHashTag)
			if tokenClientId == clientId { // with same token - check if bound
				appKey := strings.TrimSpace(c.Config.Get(KEY_APP_KEY))
				if appKey != "" { // and bound
					unboundToken = false
					klog.Warning("The storage is already initialized with same token")
				} else { // not bound
					klog.Warning("The storage is already initialized but not bound")
				}
			} else { // initialized with different token
				return errors.New("the storage is already initialized with a different token - Client ID: " + clientId)
			}
		}
	}

	if clientId != "" && !unboundToken {
		// Keep the client key if the app key is not in storage.
		if strings.TrimSpace(c.Config.Get(KEY_APP_KEY)) != "" {
			klog.Debug("Already bound")
			if c.Config.Get(KEY_CLIENT_KEY) != "" {
				c.Config.Delete(KEY_CLIENT_KEY)
			}
		}
	} else {
		existingSecretKey := c.LoadSecretKey()
		if esk := strings.TrimSpace(existingSecretKey); esk == "" {
			return errors.New("cannot locate the One Time Token")
		}

		existingSecretKeyBytes := UrlSafeStrToBytes(existingSecretKey)
		existingSecretKeyHash := Base64HmacFromString(existingSecretKeyBytes, clientIdHashTag)

		c.Config.Delete(KEY_CLIENT_ID)
		c.Config.Delete(KEY_PRIVATE_KEY)
		c.Config.Delete(KEY_APP_KEY)

		c.Config.Set(KEY_CLIENT_ID, existingSecretKeyHash)

		if privateKeyStr := strings.TrimSpace(c.Config.Get(KEY_PRIVATE_KEY)); privateKeyStr == "" {
			if privateKeyDer, err := GeneratePrivateKeyDer(); err == nil {
				if cfg := c.Config.Set(KEY_PRIVATE_KEY, BytesToBase64(privateKeyDer)); len(cfg) < 1 {
					return errors.New("failed to set the private key")
				}
			} else {
				return errors.New("failed to generate private key. " + err.Error())
			}
		}
	}
	return nil
}

// Returns client_id from the environment variable, config file, or in the code
func (c *SecretsManager) LoadSecretKey() string {
	// Case 1: Environment Variable
	currentSecretKey := ""
	if envSecretKey := strings.TrimSpace(os.Getenv("KSM_TOKEN")); envSecretKey != "" {
		// Split regional token format (e.g., "US:TOKEN") - compatible with Go 1.16+
		if parts := strings.SplitN(envSecretKey, ":", 2); len(parts) == 2 && strings.TrimSpace(parts[1]) != "" {
			envSecretKey = strings.TrimSpace(parts[1])
		}
		currentSecretKey = envSecretKey
		klog.Info("Secret key found in environment variable")
	}

	// Case 2: Code
	codeSecretKey := strings.TrimSpace(c.Token)
	if currentSecretKey == "" && codeSecretKey != "" {
		currentSecretKey = codeSecretKey
		klog.Info("Secret key found in code")
	}

	// Case 3: Config storage
	if currentSecretKey == "" {
		if configSecretKey := strings.TrimSpace(c.Config.Get(KEY_CLIENT_KEY)); configSecretKey != "" {
			currentSecretKey = configSecretKey
			klog.Info("Secret key found in configuration file")
		}
	}

	return strings.TrimSpace(currentSecretKey)
}

func (c *SecretsManager) GenerateTransmissionKey(keyId string) *TransmissionKey {
	serverPublicKey, ok := keeperServerPublicKeys[keyId]
	if !ok || strings.TrimSpace(serverPublicKey) == "" {
		klog.Error(fmt.Sprintf("The public key id %s does not exist.", keyId))
		return nil
	}

	transmissionKey, err := GenerateRandomBytes(Aes256KeySize)
	if err != nil {
		klog.Error("Failed to generate the transmission key. " + err.Error())
	} else if len(transmissionKey) != Aes256KeySize {
		klog.Error("Failed to generate the transmission key with correct length. Key length: " + strconv.Itoa(len(transmissionKey)))
	}

	serverPublicRawKeyBytes := UrlSafeStrToBytes(serverPublicKey)
	encryptedKey, err := PublicEncrypt(transmissionKey, serverPublicRawKeyBytes, nil)
	if err != nil {
		klog.Error("Failed to encrypt transmission key. " + err.Error())
	}

	return &TransmissionKey{
		PublicKeyId:  keyId,
		Key:          transmissionKey,
		EncryptedKey: encryptedKey,
	}
}

func (c *SecretsManager) PrepareContext() *Context {
	// Get the index of the public key we need to use.
	// If not set, set it the default and save it back into the config.
	keyId := c.serverPublicKeyId()

	// Generate the transmission key using the public key at the key id index
	transmissionKey := c.GenerateTransmissionKey(keyId)
	if transmissionKey == nil {
		klog.Error("failed to prepare context - error(s) generating the transmission key")
		return nil
	}
	clientId := strings.TrimSpace(c.Config.Get(KEY_CLIENT_ID))
	secretKey := []byte{}

	// While not used in the normal operations, it's used for mocking unit tests.
	if appKey := c.Config.Get(KEY_APP_KEY); appKey != "" {
		secretKey = decodeBase64NoLog(appKey)
	}

	if clientId == "" {
		klog.Error("failed to prepare context - Client ID is missing from the configuration")
		return nil
	}
	clientIdBytes := Base64ToBytes(clientId)
	context := &Context{
		TransmissionKey: *transmissionKey,
		ClientId:        clientIdBytes,
		ClientKey:       secretKey,
	}
	// Preserve Transport and Sleep from existing context if it exists
	if c.context != nil && *c.context != nil {
		context.Transport = (*c.context).Transport
		context.Sleep = (*c.context).Sleep
	}
	if c.context != nil {
		*c.context = context
	}

	return context
}

func (c *SecretsManager) encryptAndSignPayload(transmissionKey *TransmissionKey, payload interface{}) (res *EncryptedPayload, err error) {
	payloadJsonStr := ""
	switch v := payload.(type) {
	case nil:
		return nil, errors.New("error converting payload - payload == nil")
	case *CreatePayload:
		if payloadJsonStr, err = v.CreatePayloadToJson(); err != nil {
			return nil, errors.New("error converting create payload to JSON: " + err.Error())
		}
	case *GetPayload:
		if payloadJsonStr, err = v.GetPayloadToJson(); err != nil {
			return nil, errors.New("error converting get payload to JSON: " + err.Error())
		}
	case *UpdatePayload:
		if payloadJsonStr, err = v.UpdatePayloadToJson(); err != nil {
			return nil, errors.New("error converting update payload to JSON: " + err.Error())
		}
	case *DeletePayload:
		if payloadJsonStr, err = v.DeletePayloadToJson(); err != nil {
			return nil, errors.New("error converting delete payload to JSON: " + err.Error())
		}
	case *CreateFolderPayload:
		if payloadJsonStr, err = v.CreateFolderPayloadToJson(); err != nil {
			return nil, errors.New("error converting create folder payload to JSON: " + err.Error())
		}
	case *UpdateFolderPayload:
		if payloadJsonStr, err = v.UpdateFolderPayloadToJson(); err != nil {
			return nil, errors.New("error converting update folder payload to JSON: " + err.Error())
		}
	case *DeleteFolderPayload:
		if payloadJsonStr, err = v.DeleteFolderPayloadToJson(); err != nil {
			return nil, errors.New("error converting delete folder payload to JSON: " + err.Error())
		}
	case *CompleteTransactionPayload:
		if payloadJsonStr, err = v.CompleteTransactionPayloadToJson(); err != nil {
			return nil, errors.New("error converting complete transaction payload to JSON: " + err.Error())
		}
	case *FileUploadPayload:
		if payloadJsonStr, err = v.FileUploadPayloadToJson(); err != nil {
			return nil, errors.New("error converting file upload payload to JSON: " + err.Error())
		}
	default:
		return nil, fmt.Errorf("error converting payload - unknown payload type for '%v'", v)
	}

	// Check the configuration and get the token before encrypting anything.
	oidc, err := isOidcConfig(c.Config)
	if err != nil {
		return nil, err
	}
	oidcToken, oidcSource := "", ""
	if oidc {
		if err = validateOidcConfig(c.Config); err != nil {
			return nil, err
		}
		if oidcToken, oidcSource, err = c.resolveOidcToken(); err != nil {
			return nil, err
		}
	}

	payloadBytes := StringToBytes(payloadJsonStr)

	encryptedPayload, err := EncryptAesGcm(payloadBytes, transmissionKey.Key)
	if err != nil {
		return nil, errors.New("error encrypting the payload: " + err.Error())
	}

	if oidc {
		// A federated client has no private key, so nothing is signed. The token is encrypted
		// with this request's transmission key and never sent in the clear.
		encryptedToken, err := EncryptAesGcm([]byte(oidcToken), transmissionKey.Key)
		if err != nil {
			return nil, errors.New("error encrypting the OIDC token")
		}
		return &EncryptedPayload{
			EncryptedPayload: encryptedPayload,
			Authorization:    "EncryptedBearer " + BytesToBase64(encryptedToken),
			oidcTokenSource:  oidcSource,
		}, nil
	}

	encryptedKey := transmissionKey.EncryptedKey
	signatureBase := make([]byte, 0, len(encryptedKey)+len(encryptedPayload))
	signatureBase = append(signatureBase, encryptedKey...)
	signatureBase = append(signatureBase, encryptedPayload...)

	privateKey := c.Config.Get(KEY_PRIVATE_KEY)
	pk, err := DerBase64PrivateKeyToPrivateKey(privateKey)
	if err != nil {
		return nil, errors.New("error loading private key: " + err.Error())
	}

	signature, err := Sign(signatureBase, pk)
	if err != nil {
		return nil, errors.New("error generating signature: " + err.Error())
	}

	return &EncryptedPayload{
		EncryptedPayload: encryptedPayload,
		Signature:        signature,
	}, nil
}

func (c *SecretsManager) prepareGetPayload(queryOptions QueryOptions) (res *GetPayload, err error) {
	payload := GetPayload{
		ClientVersion: keeperSecretsManagerClientId,
		ClientId:      c.Config.Get(KEY_CLIENT_ID),
	}

	if payload.ClientId == "" {
		return nil, errors.New("client ID is missing from the configuration")
	}

	if appKeyStr := c.Config.Get(KEY_APP_KEY); strings.TrimSpace(appKeyStr) == "" {
		if publicKeyBytes, err := extractPublicKeyBytes(c.Config.Get(KEY_PRIVATE_KEY)); err == nil {
			publicKeyBase64 := BytesToBase64(publicKeyBytes)
			// passed once when binding
			payload.PublicKey = publicKeyBase64
		} else {
			return nil, errors.New("error extracting public key for get payload")
		}
	}

	if len(queryOptions.RecordsFilter) > 0 {
		payload.RequestedRecords = queryOptions.RecordsFilter
	}
	if len(queryOptions.FoldersFilter) > 0 {
		payload.RequestedFolders = queryOptions.FoldersFilter
	}
	if queryOptions.RequestLinks {
		payload.RequestLinks = queryOptions.RequestLinks
	}

	return &payload, nil
}

// filterStrings removes from source all strings in remove
func filterStrings(source, remove []string) []string {
	removeMap := make(map[string]struct{})
	for _, s := range remove {
		removeMap[s] = struct{}{}
	}

	var result []string
	for _, s := range source {
		if _, found := removeMap[s]; !found {
			result = append(result, s)
		}
	}

	return result
}

func toStringSliceAll(input []interface{}) []string {
	result := make([]string, len(input))
	for i, v := range input {
		result[i] = fmt.Sprint(v)
	}
	return result
}

func stringsToInterfaces(strs []string) []interface{} {
	interfaces := make([]interface{}, len(strs))
	for i, v := range strs {
		interfaces[i] = v
	}
	return interfaces
}

func (c *SecretsManager) prepareUpdatePayload(record *Record, updateOptions *UpdateOptions) (res *UpdatePayload, err error) {
	payload := UpdatePayload{
		ClientVersion: keeperSecretsManagerClientId,
		ClientId:      c.Config.Get(KEY_CLIENT_ID),
	}

	// for update, UID of the record
	payload.RecordUid = record.Uid
	payload.Revision = record.Revision
	if updateOptions != nil && len(updateOptions.LinksToRemove) > 0 {
		payload.LinksToRemove = updateOptions.LinksToRemove
		if fileRefs, err := record.GetStandardFieldValue("fileRef", false); err == nil && len(fileRefs) > 0 {
			refs := toStringSliceAll(fileRefs)
			newRefs := filterStrings(refs, updateOptions.LinksToRemove)
			if len(newRefs) != len(fileRefs) {
				value := stringsToInterfaces(newRefs)
				record.SetStandardFieldValue("fileRef", value)
			}
		}
	}

	rawJsonBytes := StringToBytes(record.RawJson)
	if encryptedRawJsonBytes, err := EncryptAesGcm(rawJsonBytes, record.RecordKeyBytes); err == nil {
		payload.Data = BytesToUrlSafeStr(encryptedRawJsonBytes)
	} else {
		return nil, err
	}

	// transaction type - General or Rotation
	if updateOptions != nil && updateOptions.TransactionType != TransactionTypeNone {
		payload.TransactionType = updateOptions.TransactionType
	}

	return &payload, nil
}

func (c *SecretsManager) prepareCompleteTransactionPayload(recordUid string) (res *CompleteTransactionPayload, err error) {
	payload := CompleteTransactionPayload{
		ClientVersion: keeperSecretsManagerClientId,
		ClientId:      c.Config.Get(KEY_CLIENT_ID),
		RecordUid:     recordUid,
	}

	if payload.ClientId == "" {
		return nil, errors.New("client ID is missing from the configuration")
	}

	if payload.RecordUid == "" {
		return nil, errors.New("record UID is missing from CompleteTransactionPayload")
	}

	return &payload, nil
}

func (c *SecretsManager) prepareDeletePayload(recordUids []string) (res *DeletePayload, err error) {
	clientId := c.Config.Get(KEY_CLIENT_ID)
	if clientId == "" {
		return nil, errors.New("client ID is missing from the configuration")
	}

	klog.Info(fmt.Sprintf("recordUIDs: %v", recordUids))
	payload := DeletePayload{
		ClientVersion: keeperSecretsManagerClientId,
		ClientId:      c.Config.Get(KEY_CLIENT_ID),
		RecordUids:    recordUids,
	}

	return &payload, nil
}

func (c *SecretsManager) prepareCreatePayload(record *Record, createOptions CreateOptions, folderKey []byte) (res *CreatePayload, err error) {
	payload := CreatePayload{
		ClientVersion: keeperSecretsManagerClientId,
		ClientId:      c.Config.Get(KEY_CLIENT_ID),
		FolderUid:     createOptions.FolderUid,
		SubFolderUid:  createOptions.SubFolderUid,
	}

	ownerPublicKey := strings.TrimSpace(c.Config.Get(KEY_OWNER_PUBLIC_KEY))
	if ownerPublicKey == "" {
		return nil, fmt.Errorf("unable to create record - App owner public key is missing. Looks like application was created using outdated client (Web Vault or Commander)")
	}
	ownerPublicKeyBytes := Base64ToBytes(ownerPublicKey)

	if strings.TrimSpace(createOptions.FolderUid) == "" {
		return nil, fmt.Errorf("unable to create record - missing folder UID")
	}
	if len(folderKey) == 0 {
		return nil, fmt.Errorf("unable to create record - folder key for '%s' missing", createOptions.FolderUid)
	}
	if strings.TrimSpace(payload.ClientId) == "" {
		return nil, fmt.Errorf("unable to create record - client Id is missing from the configuration")
	}
	if record == nil {
		return nil, fmt.Errorf("unable to create record - missing record data")
	}

	// convert any record UID in Base64 encoding to UrlSafeBase64
	recordUid := BytesToUrlSafeStr(Base64ToBytes(record.Uid))
	payload.RecordUid = recordUid

	rawJsonBytes := StringToBytes(record.RawJson)
	if encryptedRawJsonBytes, err := EncryptAesGcm(rawJsonBytes, record.RecordKeyBytes); err == nil {
		payload.Data = BytesToBase64(encryptedRawJsonBytes)
	} else {
		return nil, err
	}

	if encryptedFolderKey, err := EncryptAesGcm(record.RecordKeyBytes, folderKey); err == nil {
		payload.FolderKey = BytesToBase64(encryptedFolderKey)
	} else {
		return nil, err
	}

	if encryptedRecordKey, err := PublicEncrypt(record.RecordKeyBytes, ownerPublicKeyBytes, nil); err == nil {
		payload.RecordKey = BytesToBase64(encryptedRecordKey)
	} else {
		return nil, err
	}

	return &payload, nil
}

// padAesGcm pads record JSON with trailing spaces to at least 384 bytes and a multiple of 16
// before AES-GCM encryption, because the server rejects NSF record data under 412 encrypted bytes
// (384 plus the 12-byte nonce and the 16-byte tag). GCM hides no plaintext length, so the padding
// also hides the length of short records. JSON parsers ignore trailing spaces.
func padAesGcm(data []byte) []byte {
	padded := len(data)
	if padded < 384 {
		padded = 384
	}
	if padded%16 != 0 {
		padded += 16 - padded%16
	}
	return append(data, bytes.Repeat([]byte{' '}, padded-len(data))...)
}

// prepareCreateDrivePayload builds the create_secret body for an NSF (Keeper Drive) folder. The
// server keeps the record key wrapped with the key of the folder that holds the record, so the
// body has no owner-key wrap and no folderKey. folderKey is the key of the target folder.
func (c *SecretsManager) prepareCreateDrivePayload(record *Record, createOptions CreateOptions, folderKey []byte) (*CreatePayload, error) {
	payload := CreatePayload{
		ClientVersion: keeperSecretsManagerClientId,
		ClientId:      c.Config.Get(KEY_CLIENT_ID),
		FolderUid:     createOptions.FolderUid,
		SubFolderUid:  createOptions.SubFolderUid,
	}
	if strings.TrimSpace(createOptions.FolderUid) == "" {
		return nil, fmt.Errorf("unable to create record - missing folder UID")
	}
	if len(folderKey) == 0 {
		return nil, fmt.Errorf("unable to create record - folder key for '%s' missing", createOptions.FolderUid)
	}
	if strings.TrimSpace(payload.ClientId) == "" {
		return nil, fmt.Errorf("unable to create record - client Id is missing from the configuration")
	}
	if record == nil {
		return nil, fmt.Errorf("unable to create record - missing record data")
	}

	payload.RecordUid = BytesToUrlSafeStr(Base64ToBytes(record.Uid))

	encryptedData, err := EncryptAesGcm(padAesGcm(StringToBytes(record.RawJson)), record.RecordKeyBytes)
	if err != nil {
		return nil, err
	}
	payload.Data = BytesToBase64(encryptedData)

	wrappedRecordKey, err := EncryptAesGcm(record.RecordKeyBytes, folderKey)
	if err != nil {
		return nil, err
	}
	payload.RecordKey = BytesToBase64(wrappedRecordKey)
	return &payload, nil
}

func (c *SecretsManager) prepareFileUploadPayload(record *Record, file *KeeperFileUpload) (res *FileUploadPayload, encFileData []byte, err error) {
	payload := FileUploadPayload{
		ClientVersion: keeperSecretsManagerClientId,
		ClientId:      c.Config.Get(KEY_CLIENT_ID),
	}
	if strings.TrimSpace(payload.ClientId) == "" {
		return nil, nil, fmt.Errorf("unable to create record - client Id is missing from the configuration")
	}
	if record == nil {
		return nil, nil, fmt.Errorf("unable to create record - missing record data")
	}

	ownerPublicKey := strings.TrimSpace(c.Config.Get(KEY_OWNER_PUBLIC_KEY))
	if ownerPublicKey == "" {
		return nil, nil, fmt.Errorf("unable to create record - owner key is missing. Looks like application was created using outdated client (Web Vault or Commander)")
	}
	ownerPublicKeyBytes := Base64ToBytes(ownerPublicKey)

	fileData := KeeperFileData{
		Title:        file.Title,
		Name:         file.Name,
		Type:         file.Type,
		Size:         int64(len(file.Data)),
		LastModified: NowMilliseconds(),
	}

	fileRecordBytes := ""
	if fd, err := json.Marshal(fileData); err == nil {
		fileRecordBytes = string(fd)
	} else {
		return nil, nil, err
	}

	fileRecordKeyBytes, _ := GetRandomBytes(32)
	fileRecordUidBytes, _ := GetRandomBytes(16)
	payload.FileRecordUid = BytesToUrlSafeStr(fileRecordUidBytes)

	if encryptedFileRecord, err := EncryptAesGcm([]byte(fileRecordBytes), fileRecordKeyBytes); err == nil {
		payload.FileRecordData = BytesToUrlSafeStr(encryptedFileRecord)
	} else {
		return nil, nil, err
	}
	if encryptedFileRecordKey, err := PublicEncrypt(fileRecordKeyBytes, ownerPublicKeyBytes, nil); err == nil {
		payload.FileRecordKey = BytesToBase64(encryptedFileRecordKey)
	} else {
		return nil, nil, err
	}
	if encryptedLinkKey, err := EncryptAesGcm(fileRecordKeyBytes, record.RecordKeyBytes); err == nil {
		payload.LinkKey = BytesToBase64(encryptedLinkKey)
	} else {
		return nil, nil, err
	}

	encryptedFileData, err := EncryptAesGcm(file.Data, fileRecordKeyBytes)
	if err == nil {
		payload.FileSize = len(encryptedFileData)
	} else {
		return nil, nil, err
	}

	payload.OwnerRecordUid = record.Uid
	payload.OwnerRecordRevision = record.Revision

	if exists := record.FieldExists("fields", "fileRef"); !exists {
		fref := NewFileRef("")
		fref.Value = []string{}
		record.InsertField("fields", fref)
		record.update()
	}
	fileRefs, err := record.GetStandardFieldValue("fileRef", false)
	if err != nil {
		return nil, nil, err
	}
	if len(fileRefs) > 0 {
		fileRefs = append(fileRefs, payload.FileRecordUid)
		record.SetStandardFieldValue("fileRef", fileRefs)
	} else {
		record.SetStandardFieldValue("fileRef", payload.FileRecordUid)
	}

	ownerRecordJson := DictToJson(record.RecordDict)
	ownerRecordBytes := StringToBytes(ownerRecordJson)
	if encryptedOwnerRecord, err := EncryptAesGcm(ownerRecordBytes, record.RecordKeyBytes); err == nil {
		payload.OwnerRecordData = BytesToUrlSafeStr(encryptedOwnerRecord)
	} else {
		return nil, nil, err
	}

	return &payload, encryptedFileData, nil
}

func (c *SecretsManager) prepareCreateFolderPayload(createOptions CreateOptions, folderName string, sharedFolderKey []byte) (res *CreateFolderPayload, err error) {
	payload := CreateFolderPayload{
		ClientVersion:   keeperSecretsManagerClientId,
		ClientId:        c.Config.Get(KEY_CLIENT_ID),
		SharedFolderUid: createOptions.FolderUid,
		ParentUid:       createOptions.SubFolderUid,
		FolderUid:       GenerateUid(),
	}

	if strings.TrimSpace(payload.ClientId) == "" {
		return nil, fmt.Errorf("unable to update folder - client Id is missing from the configuration")
	}

	// Classic subfolders stay AES-CBC (64-byte wrapped key) until CBC is retired. Do not switch
	// this to AES-GCM: clients that read a 60-byte key under a classic parent as an NSF key,
	// including Go 1.7.0 and Commander, cannot open the folder.
	folderKey, _ := GetRandomBytes(32)
	if encryptedFolderKey, err := EncryptAesCbc(folderKey, sharedFolderKey); err == nil {
		payload.SharedFolderKey = BytesToUrlSafeStr(encryptedFolderKey)
	} else {
		return nil, err
	}

	keeperFolderName := map[string]interface{}{"name": folderName}
	folderDataJson := DictToJson(keeperFolderName)
	folderDataBytes := []byte(folderDataJson)
	if encryptedFolderData, err := EncryptAesCbc(folderDataBytes, folderKey); err == nil {
		payload.Data = BytesToUrlSafeStr(encryptedFolderData)
	} else {
		return nil, err
	}

	return &payload, nil
}

// prepareUpdateFolderPayload writes folderData back with only the name replaced. The web vault keeps
// more than the name there (the color), so a name-only write would erase it. Do not build the data
// from the name alone, and do not log or return it in an error: it is folder metadata.
func (c *SecretsManager) prepareUpdateFolderPayload(folderUid string, folderName string, folderKey []byte, useGcm bool, folderData map[string]interface{}) (res *UpdateFolderPayload, err error) {
	payload := UpdateFolderPayload{
		ClientVersion: keeperSecretsManagerClientId,
		ClientId:      c.Config.Get(KEY_CLIENT_ID),
		FolderUid:     folderUid,
	}

	// Copy so the caller's folder object keeps its own data.
	keeperFolderData := make(map[string]interface{}, len(folderData)+1)
	for key, value := range folderData {
		keeperFolderData[key] = value
	}
	keeperFolderData["name"] = folderName
	folderDataBytes, err := json.Marshal(keeperFolderData)
	if err != nil {
		return nil, fmt.Errorf("unable to update folder - folder data for %s cannot be serialized", folderUid)
	}
	// Use the same cipher the folder was created with (KSM-1064)
	var encryptErr error
	var encryptedFolderData []byte
	if useGcm {
		encryptedFolderData, encryptErr = EncryptAesGcm(folderDataBytes, folderKey)
	} else {
		encryptedFolderData, encryptErr = EncryptAesCbc(folderDataBytes, folderKey)
	}
	if encryptErr == nil {
		payload.Data = BytesToUrlSafeStr(encryptedFolderData)
	} else {
		return nil, encryptErr
	}

	if strings.TrimSpace(payload.ClientId) == "" {
		return nil, fmt.Errorf("unable to update folder - client Id is missing from the configuration")
	}

	return &payload, nil
}

func (c *SecretsManager) prepareDeleteFolderPayload(folderUids []string, forceDeletion bool) (res *DeleteFolderPayload, err error) {
	payload := DeleteFolderPayload{
		ClientVersion: keeperSecretsManagerClientId,
		ClientId:      c.Config.Get(KEY_CLIENT_ID),
		FolderUids:    folderUids,
		ForceDeletion: forceDeletion,
	}

	if strings.TrimSpace(payload.ClientId) == "" {
		return nil, fmt.Errorf("unable to delete folder - client Id is missing from the configuration")
	}

	return &payload, nil
}

type queryCacheMode uint8

const (
	queryCacheOff queryCacheMode = iota
	queryCacheReadWrite
	queryCacheDeferredWrite
)

func (c *SecretsManager) PostQuery(path string, payload interface{}) ([]byte, error) {
	cacheMode := queryCacheReadWrite
	if c.bindPending() {
		switch path {
		case "get_secret", "get_folders":
			cacheMode = queryCacheOff
		default:
			if _, _, err := c.readResponse("get_folders", QueryOptions{}); err != nil {
				return nil, err
			}
		}
	}
	return c.postQuery(path, payload, cacheMode)
}

func (c *SecretsManager) postQuery(path string, payload interface{}, cacheMode queryCacheMode) ([]byte, error) {
	body, _, err := c.postQueryWithCache(path, payload, cacheMode)
	return body, err
}

func (c *SecretsManager) postQueryWithCache(path string, payload interface{}, cacheMode queryCacheMode) (body, cacheEntry []byte, err error) {
	keeperServer := GetServerHostname(c.Hostname, c.Config)
	url := fmt.Sprintf("https://%s/api/rest/sm/v1/%s", keeperServer, path)
	useCache := c.cache != nil && path == "get_secret"
	readCache := useCache && cacheMode == queryCacheReadWrite
	writeCache := useCache && cacheMode != queryCacheOff
	var transmissionKey *TransmissionKey
	var ksmRs *KsmHttpResponse
	if c.context != nil { // context is used in tests only
		if pc := c.PrepareContext(); pc != nil {
			*c.context = pc
		}
	}

	sleep := time.Sleep
	if c.context != nil && *c.context != nil && (*c.context).Sleep != nil {
		sleep = (*c.context).Sleep
	}
	throttleAttempt := 0
	keyRotations := 0
	oidcTokenSource := ""

	for {
		transmissionKeyId := c.serverPublicKeyId()

		transmissionKey = c.GenerateTransmissionKey(transmissionKeyId)
		if transmissionKey == nil {
			return nil, nil, errors.New("error generating the transmission key")
		}

		if c.context != nil {
			(*c.context).TransmissionKey = *transmissionKey
		}
		encryptedPayloadAndSignature, err := c.encryptAndSignPayload(transmissionKey, payload)
		if err != nil {
			return nil, nil, fmt.Errorf("error encrypting payload: %w", err)
		}
		oidcTokenSource = encryptedPayloadAndSignature.oidcTokenSource

		ksmRs, err = c.PostFunction(url, transmissionKey, encryptedPayloadAndSignature, c.VerifySslCerts)
		if err != nil {
			if errors.Is(err, errInvalidProxyURL) {
				return nil, nil, fmt.Errorf("error during POST request: %w", err)
			}
			if readCache {
				if cachedData, cerr := c.cache.GetCachedValue(); cerr == nil && len(cachedData) >= Aes256KeySize {
					klog.Warning(fmt.Sprintf("network error contacting Keeper API (%v); serving cached records", err))
					transmissionKey.Key = cachedData[:Aes256KeySize]
					data := cachedData[Aes256KeySize:]
					ksmRs = NewKsmHttpResponse(200, data, nil)
					break
				}
			}
			return nil, nil, errors.New("error during POST request: " + err.Error())
		}

		if ksmRs.StatusCode == 200 {
			if writeCache {
				data := make([]byte, 0, len(transmissionKey.Key)+len(ksmRs.Data))
				data = append(data, transmissionKey.Key...)
				data = append(data, ksmRs.Data...)
				if cacheMode == queryCacheDeferredWrite {
					cacheEntry = data
				} else {
					c.cache.SaveCachedValue(data)
				}
			}
			break
		}
		if readCache {
			if cachedData, cerr := c.cache.GetCachedValue(); cerr == nil && len(cachedData) >= Aes256KeySize {
				transmissionKey.Key = cachedData[:Aes256KeySize]
				ksmRs = NewKsmHttpResponse(200, cachedData[Aes256KeySize:], nil)
				break
			}
		}

		// Throttle retry with exponential backoff + jitter. Detected before HandleHttpError so the
		// existing key-rotation retry path is left untouched. The backend answers 429; 403 stays
		// accepted because a second rate limiter may still use it. Do not narrow this to one status.
		// Gated on the status so a response with any other status (e.g. 500/502) that carries a
		// {"error":"throttled"} body is not mistaken for a throttle and retried.
		if ksmRs.StatusCode == 429 || ksmRs.StatusCode == 403 {
			if retryAfter, throttled := parseThrottle(ksmRs.Data); throttled {
				if throttleAttempt >= maxThrottleRetries {
					klog.Error(fmt.Sprintf("Request throttled; exhausted %d retries", maxThrottleRetries))
					return nil, nil, fmt.Errorf("POST Error: %w", ErrThrottled)
				}
				delay := throttleDelay(throttleAttempt, retryAfter)
				klog.Warning(fmt.Sprintf("Request throttled (attempt %d/%d); retrying in %v",
					throttleAttempt+1, maxThrottleRetries, delay))
				sleep(delay)
				throttleAttempt++
				continue
			}
		}

		// Handle the error. Handler will return a retry status if it is a recoverable error.
		if retry, httpErr := c.HandleHttpError(ksmRs.HttpResponse, ksmRs.Data, err); !retry {
			if httpErr == nil {
				httpErr = errors.New("N/A")
			}
			var khe *KeeperHTTPError
			if oidcTokenSource != "" && errors.As(httpErr, &khe) {
				httpErr = &OidcRequestError{TokenSource: oidcTokenSource, Err: khe}
			}
			klog.Error("POST Error: " + httpErr.Error())
			return nil, nil, fmt.Errorf("POST Error: %w", httpErr)
		}
		// The only retry HandleHttpError asks for is a server key rotation. Stop if the server
		// keeps asking, so a configuration that cannot keep the new key id does not loop forever.
		keyRotations++
		if keyRotations > maxKeyRotationRetries {
			klog.Error(fmt.Sprintf("The server asked for a different public key %d times; giving up", keyRotations))
			return nil, nil, fmt.Errorf("POST Error: the server public key rotation did not complete after %d attempts", maxKeyRotationRetries)
		}
	}

	if ksmRs != nil && len(ksmRs.Data) > 0 {
		body, err = Decrypt(ksmRs.Data, transmissionKey.Key)
		if err != nil {
			return body, nil, err
		}
		return body, cacheEntry, nil
	}

	// break out of the loop only on success - empty body/data is a valid response ex. for update
	return []byte{}, cacheEntry, err
}

func (c *SecretsManager) PostFunction(
	url string,
	transmissionKey *TransmissionKey,
	encryptedPayloadAndSignature *EncryptedPayload,
	verifySslCerts bool) (*KsmHttpResponse, error) {

	rq, err := http.NewRequest("POST", url, bytes.NewBuffer(encryptedPayloadAndSignature.EncryptedPayload))
	if err != nil {
		return NewKsmHttpResponse(0, nil, nil), err
	}

	rq.Header.Set("Content-Type", "application/octet-stream")
	rq.Header.Set("Content-Length", fmt.Sprint(len(encryptedPayloadAndSignature.EncryptedPayload)))
	rq.Header.Set("PublicKeyId", transmissionKey.PublicKeyId)
	rq.Header.Set("TransmissionKey", BytesToBase64(transmissionKey.EncryptedKey))
	if encryptedPayloadAndSignature.Authorization != "" {
		rq.Header.Set("Authorization", encryptedPayloadAndSignature.Authorization)
	} else {
		rq.Header.Set("Authorization", fmt.Sprintf("Signature %s", BytesToBase64(encryptedPayloadAndSignature.Signature)))
	}
	// klog.Debug(rq.Header)

	// Use Context.Transport for test mocking, otherwise use getTransport
	var tr http.RoundTripper
	if c.context != nil && *c.context != nil && (*c.context).Transport != nil {
		tr = (*c.context).Transport
	} else {
		transport, err := getTransport(c.ProxyUrl, verifySslCerts)
		if err != nil {
			return NewKsmHttpResponse(0, nil, nil), err
		}
		tr = transport
	}
	client := &http.Client{Transport: tr}

	rs, err := client.Do(rq)
	if err != nil {
		return NewKsmHttpResponse(0, nil, rs), err
	}
	defer rs.Body.Close()

	rsBody, err := io.ReadAll(rs.Body)
	return NewKsmHttpResponse(rs.StatusCode, rsBody, rs), err
}

// throttleJitter returns a jitter multiplier in [0, 0.25). One-sided so delay is always >= floor,
// preventing a retry before the backend's 10s memcached window expires. Package var so tests can pin it.
var throttleJitter = func() float64 { return rand.Float64() * 0.25 }

// parseThrottle reports whether body is a backend throttle error (result_code/error == "throttled")
// and returns its optional retry_after (seconds, >= 0). It returns (0, false) for any non-throttle
// response (including non-JSON bodies) so the caller falls through to normal error handling.
func parseThrottle(body []byte) (retryAfter float64, throttled bool) {
	responseDict := JsonToDict(string(body))
	if len(responseDict) == 0 {
		return 0, false
	}
	rc, found := responseDict["result_code"]
	if !found {
		rc, found = responseDict["error"]
	}
	if !found || fmt.Sprintf("%v", rc) != "throttled" {
		return 0, false
	}
	if ra, ok := responseDict["retry_after"]; ok {
		switch v := ra.(type) {
		case float64:
			retryAfter = v
		case string:
			if f, err := strconv.ParseFloat(v, 64); err == nil {
				retryAfter = f
			}
		}
		if retryAfter < 0 {
			retryAfter = 0
		}
	}
	return retryAfter, true
}

// throttleDelay computes the backoff delay for a 0-based attempt: retry_after when provided (> 0),
// otherwise exponential backoff (baseThrottleDelaySec * 2**attempt -> 11s, 22s, 44s, 88s, 176s).
// A 0 to +25% jitter is applied (one-sided so delay is always >= floor).
func throttleDelay(attempt int, retryAfter float64) time.Duration {
	var sec float64
	if retryAfter > 0 {
		sec = retryAfter
	} else {
		sec = float64(baseThrottleDelaySec * (1 << uint(attempt)))
	}
	if sec > float64(maxThrottleDelaySec) {
		sec = float64(maxThrottleDelaySec)
	}
	sec += sec * throttleJitter()
	return time.Duration(sec * float64(time.Second))
}

func (c *SecretsManager) HandleHttpError(rs *http.Response, body []byte, httpError error) (retry bool, err error) {
	retry = false
	err = httpError
	logMessage := fmt.Sprintf("Error: %s  (http error code: %d, raw: %s)", rs.Status, rs.StatusCode, string(body))

	// switch to warning for recoverable errors - ex. key rotation
	keyRotation := false
	if matched, err := regexp.MatchString(`"key_id"\s*:\s*\d+\s*(?:\,|\})`, string(body)); err == nil && matched {
		if matched, err = regexp.MatchString(`"error"\s*:\s*"key"|"message"\s*:\s*"invalid key id"`, string(body)); err == nil && matched {
			keyRotation = true
		}
	}

	if keyRotation {
		klog.Warning(logMessage)
	} else {
		klog.Error(logMessage)
	}

	responseDict := JsonToDict(string(body))
	if len(responseDict) == 0 {
		// Non-JSON body — unknown error not from the Keeper backend.
		return false, &KeeperHTTPError{StatusCode: rs.StatusCode, Body: body}
	}

	// Try to get the error from result_code, then from error.
	rc, found := responseDict["result_code"]
	if !found {
		rc, found = responseDict["error"]
	}
	rcStr := ""
	if found {
		rcStr = fmt.Sprintf("%v", rc)
	}

	if found && rcStr == "invalid_client_version" {
		klog.Error(fmt.Sprintf("Client version %s was not registered in the backend", keeperSecretsManagerClientId))
		additionalInfo := ""
		if ai, ok := responseDict["additional_info"]; ok {
			additionalInfo = fmt.Sprintf("%v", ai)
		}
		return false, &KeeperHTTPError{StatusCode: rs.StatusCode, ResultCode: rcStr, Message: additionalInfo}
	} else if found && rcStr == "key" {
		// The server wants us to use a different public key.
		keyId := ""
		if kid, ok := responseDict["key_id"]; ok {
			keyId = fmt.Sprintf("%v", kid)
		}
		klog.Info(fmt.Sprintf("Server has requested we use public key %v", keyId))
		if len(keyId) == 0 {
			return false, &KeeperHTTPError{StatusCode: rs.StatusCode, ResultCode: rcStr, Message: "the public key is blank from the server"}
		} else if _, found := keeperServerPublicKeys[keyId]; found {
			before := strings.TrimSpace(c.Config.Get(KEY_SERVER_PUBLIC_KEY_ID))
			cfg := c.Config.Set(KEY_SERVER_PUBLIC_KEY_ID, keyId)
			if strings.TrimSpace(c.Config.Get(KEY_SERVER_PUBLIC_KEY_ID)) == keyId {
				c.mu.Lock()
				c.unsavedKeyId = nil
				c.mu.Unlock()
				// The only normal exit from this method
				return true, nil
			}
			if c.IsOidcConfig() {
				// A federated configuration is often mounted read-only (a Kubernetes Secret,
				// for example). Keep the new key id in memory for this client.
				c.mu.Lock()
				c.unsavedKeyId = &unsavedServerKeyId{stored: before, rotated: keyId}
				warn := !c.unsavedKeyIdWarned
				c.unsavedKeyIdWarned = true
				c.mu.Unlock()
				if warn {
					klog.Warning("WARNING: Could not save the serverPublicKeyId to the configuration. The SDK keeps the id in memory only.")
				}
				return true, nil
			}
			if len(cfg) > 0 {
				return true, nil
			}
			// read-only or inaccessible configuration
			return false, errors.New("failed to switch the server public key")
		}
		return false, &KeeperHTTPError{StatusCode: rs.StatusCode, ResultCode: rcStr, Message: fmt.Sprintf("the public key at %v does not exist in the SDK", keyId)}
	} else if found {
		responseMsg := "N/A"
		if m, ok := responseDict["message"]; ok {
			responseMsg = fmt.Sprintf("%v", m)
		}
		return false, &KeeperHTTPError{StatusCode: rs.StatusCode, ResultCode: rcStr, Message: responseMsg}
	}

	// JSON body present but no result_code/error field — return raw body.
	return false, &KeeperHTTPError{StatusCode: rs.StatusCode, Body: body}
}

func GetSharedFolderKey(folders []*KeeperFolder, responseFolders []interface{}, parent string) []byte {
	// A server response whose parent links form a cycle never reaches a shared folder. Return nil
	// the second time a parent comes up, so the caller skips the folder. The log line names the
	// folder where the loop closes, so a cycle does not read like a missing parent. It holds a
	// folder UID only.
	visited := map[string]bool{}
	for {
		if visited[parent] {
			klog.Warning("The parent links of folder " + parent + " form a cycle that never reaches a shared folder")
			return nil
		}
		visited[parent] = true
		parentFolderUid := ""
		parentFolderParentUid := ""
		for _, f := range responseFolders {
			fmap, ok := f.(map[string]interface{})
			if !ok {
				continue
			}
			if iUid, found := fmap["folderUid"]; found && iUid != nil {
				if fuid, ok := iUid.(string); ok && fuid == parent {
					parentFolderUid = fuid
					if iPUid, found := fmap["parent"]; found && iPUid != nil {
						if pfuid, ok := iPUid.(string); ok && pfuid != "" {
							parentFolderParentUid = pfuid
						}
					}
				}
			}
		}
		if parentFolderUid == "" {
			return nil
		}
		if parentFolderParentUid == "" {
			for _, f := range folders {
				if f.FolderUid == parentFolderUid {
					return f.FolderKey
				}
			}
			return nil
		}
		parent = parentFolderParentUid
	}
}

type folderParent struct {
	uid     string
	invalid bool
}

type folderListing struct {
	folders  []*KeeperFolder
	metadata map[*KeeperFolder]map[string]interface{}
}

func (c *SecretsManager) bindPending() bool {
	return c.Config.Get(keyBindPending) == "true"
}

func (c *SecretsManager) saveBindKeys(encryptedAppKey interface{}, response map[string]interface{}) error {
	text, ok := encryptedAppKey.(string)
	if !ok {
		return errors.New("encryptedAppKey in the server response is not text")
	}
	clientKey := decodeBase64NoLog(c.Config.Get(KEY_CLIENT_KEY))
	if len(clientKey) == 0 {
		return errors.New("client key is missing from the storage")
	}
	appKey, err := Decrypt(decodeBase64NoLog(text), clientKey)
	if err != nil {
		return fmt.Errorf("failed to decrypt the application key: %w", err)
	}
	if len(appKey) == 0 {
		return errors.New("the application key in the server response is empty")
	}

	// Save the pending state first. The server can complete the bind before
	// the client receives the second response.
	if !c.bindPending() {
		c.Config.Set(keyBindPending, "true")
		if !c.bindPending() {
			return errors.New("failed to save the pending bind state")
		}
	}
	if ownerPubKey := response[string(KEY_OWNER_PUBLIC_KEY)]; ownerPubKey != nil {
		if key := strings.TrimSpace(fmt.Sprintf("%v", ownerPubKey)); key != "" {
			if cfg := c.Config.Set(KEY_OWNER_PUBLIC_KEY, key); len(cfg) < 1 {
				klog.Error("failed to set the app owner public key - file uploads and creating new records may fail")
			}
		}
	}
	c.Config.Set(KEY_APP_KEY, BytesToBase64(appKey))
	// Some storage implementations return the update even if the save fails.
	if !bytes.Equal(decodeBase64NoLog(c.Config.Get(KEY_APP_KEY)), appKey) {
		return errors.New("failed to save the application key")
	}
	c.Config.Delete(KEY_CLIENT_KEY)
	return nil
}

// readResponse completes or resumes a bind before it returns response data.
func (c *SecretsManager) readResponse(path string, options QueryOptions) (map[string]interface{}, []byte, error) {
	finishBind := c.bindPending() && strings.TrimSpace(c.Config.Get(KEY_APP_KEY)) != ""
	for {
		payload, err := c.prepareGetPayload(options)
		if err != nil {
			return nil, nil, err
		}
		if finishBind && payload.PublicKey != "" {
			return nil, nil, errors.New("cannot finish the bind: app key is missing from the storage")
		}
		cacheMode := queryCacheReadWrite
		if finishBind {
			cacheMode = queryCacheDeferredWrite
		} else if payload.PublicKey != "" {
			cacheMode = queryCacheOff
		}
		body, cacheEntry, err := c.postQueryWithCache(path, payload, cacheMode)
		if err != nil {
			return nil, nil, err
		}

		var response map[string]interface{}
		if path == "get_folders" || finishBind || payload.PublicKey != "" {
			valid := json.Unmarshal(body, &response) == nil && response != nil
			_, foldersAreArray := response["folders"].([]interface{})
			valid = valid && (response["folders"] == nil || foldersAreArray)
			if path == "get_secret" {
				_, recordsAreArray := response["records"].([]interface{})
				valid = valid && (response["records"] == nil || recordsAreArray)
			}
			if !valid {
				if finishBind {
					return nil, nil, fmt.Errorf("invalid %s response while finishing the bind", path)
				}
				return nil, nil, fmt.Errorf("invalid %s response", path)
			}
		} else {
			response = JsonToDict(string(body))
		}

		if encryptedKey := response["encryptedAppKey"]; encryptedKey != nil && encryptedKey != "" {
			if finishBind {
				return nil, nil, errors.New("the application bind did not complete")
			}
			if err := c.saveBindKeys(encryptedKey, response); err != nil {
				return nil, nil, err
			}
			finishBind = true
			continue
		}
		appKey := decodeBase64NoLog(c.Config.Get(KEY_APP_KEY))
		if len(appKey) == 0 {
			return nil, nil, errors.New("app key is missing from the storage")
		}
		if finishBind {
			c.Config.Delete(keyBindPending)
			// Read the marker again because Delete does not report a save error.
			if c.bindPending() {
				return nil, nil, errors.New("failed to clear the pending bind state")
			}
			// Keep the cache unchanged until the SDK accepts the bind reply.
			if cacheEntry != nil && c.cache != nil {
				c.cache.SaveCachedValue(cacheEntry)
			}
		}
		return response, appKey, nil
	}
}

// fetchAndDecryptFolders reads get_folders. If parents is not nil, it also
// collects parent links and keeps root keys for folder writes.
func (c *SecretsManager) fetchAndDecryptFolders(keepMetadata bool, parents map[string]folderParent) (listing folderListing, err error) {
	response, appKey, err := c.readResponse("get_folders", QueryOptions{})
	if err != nil {
		return folderListing{}, err
	}
	responseFolders, _ := response["folders"].([]interface{})

	listing.folders = []*KeeperFolder{}
	if keepMetadata {
		listing.metadata = make(map[*KeeperFolder]map[string]interface{})
	}

	for _, f := range responseFolders {
		func() {
			fmap, ok := f.(map[string]interface{})
			if !ok {
				klog.Error("Folder skipped: the entry is not an object")
				return
			}
			folderUid, _ := fmap["folderUid"].(string)
			var parent folderParent
			if raw := fmap["parent"]; raw != nil {
				uid, isString := raw.(string)
				parent = folderParent{uid: uid, invalid: !isString}
			}
			if parents != nil && folderUid != "" {
				indexed := parent
				if previous, repeated := parents[folderUid]; repeated && (previous.invalid || previous.uid != parent.uid) {
					indexed.invalid = true
				}
				parents[folderUid] = indexed
			}
			// Log the UID only. Do not log names, keys or decrypted data.
			skip := func(reason string) {
				klog.Error(fmt.Sprintf("Folder %s skipped: %s", folderUid, reason))
			}
			defer func() {
				if r := recover(); r != nil {
					skip("an error while decrypting the folder")
				}
			}()

			if parent.invalid {
				skip("the parent UID is not text")
				return
			}
			sKey, ok := fmap["folderKey"].(string)
			if !ok {
				skip("the folder key is missing or is not text")
				return
			}
			fkey := []byte{}
			useGcm := false
			if parent.uid == "" {
				if folderKey, err := Decrypt(decodeBase64NoLog(sKey), appKey); err == nil {
					fkey = folderKey
				}
			} else {
				sharedFolderKey := GetSharedFolderKey(listing.folders, responseFolders, parent.uid)
				folderKeyBytes := decodeBase64NoLog(sKey)
				// A wrapped AES-GCM subfolder key is 60 bytes.
				// A wrapped AES-CBC subfolder key is 64 bytes.
				if len(folderKeyBytes) == 60 {
					if folderKey, err := Decrypt(folderKeyBytes, sharedFolderKey); err == nil {
						fkey = folderKey
						useGcm = true
					}
				} else if folderKey, err := DecryptAesCbc(folderKeyBytes, sharedFolderKey); err == nil {
					fkey = folderKey
				}
			}
			if len(fkey) == 0 {
				skip("the folder key failed to decrypt")
				return
			}

			if data, ok := fmap["data"].(string); parents != nil && parent.uid == "" && ok && data == "" {
				// Keep the root key without metadata. Confirm the type with get_secret before a write.
				listing.folders = append(listing.folders, &KeeperFolder{FolderUid: folderUid, FolderKey: fkey})
				return
			}

			folder, metadata := newKeeperFolder(fmap, fkey, useGcm)
			if folder != nil {
				folder.hasData = metadata != nil
				listing.folders = append(listing.folders, folder)
				if keepMetadata && metadata != nil {
					listing.metadata[folder] = metadata
				}
			}
		}()
	}

	return
}

func (c *SecretsManager) fetchAndDecryptSecrets(queryOptions QueryOptions) (smr *SecretsManagerResponse, err error) {
	records := []*Record{}
	folders := []*Folder{}

	decryptedResponseDict, secretKey, err := c.readResponse("get_secret", queryOptions)
	if err != nil {
		return nil, err
	}

	recordsResp := decryptedResponseDict["records"]
	foldersResp := decryptedResponseDict["folders"]

	folderCount := 0
	foldersByUid := make(map[string]*Folder)
	if foldersResp != nil {
		if folderEntries, ok := foldersResp.([]interface{}); ok {
			folderCount = len(folderEntries)
			for _, entry := range folderEntries {
				func() {
					folderMap, ok := entry.(map[string]interface{})
					if !ok {
						klog.Error("Folder skipped: the entry is not an object")
						return
					}
					defer func() {
						if r := recover(); r != nil {
							uid, _ := folderMap["folderUid"].(string)
							klog.Error(fmt.Sprintf("Folder %s skipped due to error: %v", uid, r))
						}
					}()
					if folder := NewFolderFromJson(folderMap, secretKey); folder != nil {
						folders = append(folders, folder)
						// Use a readable NSF entry in place of a classic entry with the same UID.
						if folder.uid != "" && len(folder.key) > 0 && (foldersByUid[folder.uid] == nil || folder.IsDrive) {
							foldersByUid[folder.uid] = folder
						}
					}
				}()
			}
		} else {
			klog.Error("folder JSON is in incorrect format")
		}
	}

	recordCount := 0
	emptyInterfaceSlice := []interface{}{}
	if recordsResp != nil {
		if reflect.TypeOf(recordsResp) == reflect.TypeOf(emptyInterfaceSlice) {
			for _, r := range recordsResp.([]interface{}) {
				recordCount++
				func() {
					defer func() {
						if r := recover(); r != nil {
							if rMap, ok := r.(map[string]interface{}); ok {
								if uid, ok := rMap["recordUid"]; ok {
									klog.Error(fmt.Sprintf("Record %s skipped due to error: %v", uid, r))
								} else {
									klog.Error(fmt.Sprintf("Record skipped due to error: %v", r))
								}
							} else {
								klog.Error(fmt.Sprintf("Record skipped due to error: %v", r))
							}
						}
					}()
					recordMap := r.(map[string]interface{})
					uid, _ := recordMap["folderUid"].(string)
					folder := foldersByUid[strings.TrimSpace(uid)]
					// Use an inner folder UID only if the record has a wrapped key.
					if wrappedKey, _ := recordMap["recordKey"].(string); folder == nil && strings.TrimSpace(wrappedKey) != "" {
						innerUid, _ := recordMap["innerFolderUid"].(string)
						folder = foldersByUid[strings.TrimSpace(innerUid)]
					}
					decryptionKey := secretKey
					recordFolderUid := ""
					if folder != nil {
						decryptionKey = folder.key
						recordFolderUid = folder.uid
					}
					record := NewRecordFromJson(recordMap, decryptionKey, recordFolderUid)
					if record != nil && record.Uid != "" {
						record.IsDrive = folder != nil && folder.IsDrive
						records = append(records, record)
					}
				}()
			}
		} else {
			klog.Error("record JSON is in incorrect format")
		}
	}

	for _, folder := range folders {
		records = append(records, folder.Records()...)
	}

	klog.Debug(fmt.Sprintf("Individual record count: %d", recordCount))
	klog.Debug(fmt.Sprintf("Folder count: %d", folderCount))
	klog.Debug(fmt.Sprintf("Total record count: %d", len(records)))

	smResponse := SecretsManagerResponse{
		Records: records,
		Folders: folders,
	}

	if appDataB64, found := decryptedResponseDict["appData"]; found && appDataB64 != nil && fmt.Sprintf("%v", appDataB64) != "" {
		appDataBytes := UrlSafeStrToBytes(appDataB64.(string))
		if appDataJson, err := Decrypt(appDataBytes, secretKey); err == nil {
			appData := AppData{}
			if err := json.Unmarshal([]byte(appDataJson), &appData); err == nil {
				smResponse.AppData = appData
			} else {
				klog.Error("Error deserializing appData from JSON: " + err.Error())
			}
		} else {
			klog.Warning("Failed to decrypt appData - " + err.Error())
		}
	}
	if expiresOn, found := decryptedResponseDict["expiresOn"]; found && expiresOn != nil && fmt.Sprintf("%v", expiresOn) != "" {
		if n, ok := expiresOn.(float64); ok {
			smResponse.ExpiresOn = (int64)(n)
		} else {
			klog.Error("Error parsing ExpiresOn - expected float64 number, got ", expiresOn)
		}
	}
	if warnings, found := decryptedResponseDict["warnings"]; found && warnings != nil && fmt.Sprintf("%v", warnings) != "" {
		smResponse.Warnings = fmt.Sprintf("%v", warnings)
	}

	return &smResponse, nil
}

func (c *SecretsManager) GetSecretsFullResponse(uids []string) (response *SecretsManagerResponse, err error) {
	// Retrieve all records associated with the given application
	// optionally filtered by record uids
	queryOptions := QueryOptions{RecordsFilter: uids}
	return c.GetSecretsFullResponseWithOptions(queryOptions)
}

func (c *SecretsManager) GetSecretsFullResponseWithOptions(queryOptions QueryOptions) (response *SecretsManagerResponse, err error) {
	// Retrieve records associated with the given application
	// optionally filtered by the query options

	recordsResp, err := c.fetchAndDecryptSecrets(queryOptions)
	if err != nil {
		return nil, err
	}

	// Log warnings we got from the server
	// Will only be displayed if logging is enabled:
	if recordsResp.Warnings != "" {
		klog.Warning(recordsResp.Warnings)
	}

	return recordsResp, nil
}

// GetSecrets retrieves all records associated with the given application
// optionally filtered by uids
func (c *SecretsManager) GetSecrets(uids []string) (records []*Record, err error) {
	resp, rerr := c.GetSecretsFullResponse(uids)
	if rerr != nil || resp == nil {
		return nil, rerr
	}
	return resp.Records, rerr
}

// GetSecretsWithOptions retrieves all records associated with the given application
// optionally filtered by query options
func (c *SecretsManager) GetSecretsWithOptions(queryOptions QueryOptions) (records []*Record, err error) {
	resp, rerr := c.GetSecretsFullResponseWithOptions(queryOptions)
	if rerr != nil || resp == nil {
		return nil, rerr
	}
	return resp.Records, rerr
}

// GetFoldersOption changes what GetFoldersWithOptions returns.
type GetFoldersOption func(*getFoldersOptions)

type getFoldersOptions struct {
	includeNsf bool
}

// IncludeNsf includes the NSF (Keeper Drive) folders of the application in GetFoldersWithOptions.
func IncludeNsf() GetFoldersOption {
	return func(o *getFoldersOptions) { o.includeNsf = true }
}

// getFolderList reads get_folders. keepMetadata keeps decrypted data for UpdateFolder.
// forWrite collects parent links and keeps root keys when metadata is empty.
func (c *SecretsManager) getFolderList(keepMetadata, forWrite bool) (listing folderListing, parents map[string]folderParent, err error) {
	if forWrite {
		parents = make(map[string]folderParent)
	}
	listing, err = c.fetchAndDecryptFolders(keepMetadata, parents)
	if err != nil {
		return folderListing{}, nil, err
	}
	return listing, parents, err
}

// GetFolders returns the folder list from get_folders. It does not mark NSF folders.
func (c *SecretsManager) GetFolders() ([]*KeeperFolder, error) {
	listing, _, err := c.getFolderList(false, false)
	if err != nil {
		return nil, err
	}
	return listing.folders, nil
}

// GetFoldersWithOptions returns the folder list with the requested options.
func (c *SecretsManager) GetFoldersWithOptions(opts ...GetFoldersOption) ([]*KeeperFolder, error) {
	folders, err := c.GetFolders()
	if err != nil {
		return nil, err
	}
	var options getFoldersOptions
	for _, opt := range opts {
		opt(&options)
	}
	if options.includeNsf {
		// get_folders does not mark NSF folders. This get_secret request also
		// downloads all records the application can access.
		resp, err := c.fetchAndDecryptSecrets(QueryOptions{})
		if err != nil {
			return nil, err
		}
		folders = mergeDriveFolders(folders, resp.Folders)
	}
	return folders, nil
}

// mergeDriveFolders adds the NSF folders of a get_secret response to folders. A UID that both lists
// carry keeps the NSF copy, because only that copy has IsDrive. The later NSF entry of a repeated
// UID wins and the first position stays.
func mergeDriveFolders(folders []*KeeperFolder, responseFolders []*Folder) []*KeeperFolder {
	driveFolders := []*KeeperFolder{}
	position := map[string]int{}
	for _, rf := range responseFolders {
		if !rf.IsDrive {
			continue
		}
		kf := &KeeperFolder{FolderKey: rf.key, FolderUid: rf.uid, UseGcm: true, IsDrive: true}
		// An NSF name is optional. A folder whose data the SDK cannot read stays listed and
		// unnamed, because the NSF marker decides which writes the SDK refuses.
		if data, ok := rf.data["data"].(string); ok && data != "" && len(rf.key) > 0 {
			if plain, _, err := decryptRootFolderData(decodeBase64NoLog(data), rf.key); err == nil {
				var parsed map[string]interface{}
				if json.Unmarshal(bytes.TrimRight(plain, "\x00"), &parsed) == nil {
					if name, ok := parsed["name"].(string); ok {
						kf.Name = name
					}
				}
			}
		}
		if i, seen := position[kf.FolderUid]; seen {
			driveFolders[i] = kf
			continue
		}
		position[kf.FolderUid] = len(driveFolders)
		driveFolders = append(driveFolders, kf)
	}
	merged := make([]*KeeperFolder, 0, len(folders)+len(driveFolders))
	for _, f := range folders {
		if _, isDrive := position[f.FolderUid]; !isDrive {
			merged = append(merged, f)
		}
	}
	return append(merged, driveFolders...)
}

type recordWriteFolder struct {
	key             []byte
	isDrive         bool
	typeUnconfirmed bool
	gcmRoot         bool
}

// addRecordWriteFolder keeps the NSF entry, even if its key is not available.
// For entries of the same type, prefer one with a usable key.
func addRecordWriteFolder(folders map[string]recordWriteFolder, uid string, folder recordWriteFolder) {
	if len(folder.key) != Aes256KeySize {
		folder.key = nil
	}
	if previous, ok := folders[uid]; ok {
		if previous.isDrive && !folder.isDrive {
			return
		}
		if previous.isDrive == folder.isDrive && previous.key != nil && folder.key == nil {
			return
		}
	}
	folders[uid] = folder
}

// lookupRecordWriteFolders reads the folder type and key from a live get_secret response.
// Keep listed UIDs even when their keys cannot be read. Do not read or change the record cache.
func (c *SecretsManager) lookupRecordWriteFolders(uids []string) (map[string]recordWriteFolder, error) {
	payload, err := c.prepareGetPayload(QueryOptions{FoldersFilter: uids})
	if err != nil {
		return nil, err
	}
	if payload.PublicKey != "" {
		return nil, errors.New("unable to look up record folders: app key is missing from the storage")
	}
	body, err := c.postQuery("get_secret", payload, queryCacheOff)
	if err != nil {
		return nil, err
	}
	const invalidResponse = "invalid get_secret response when looking up record folders"
	var response *struct {
		Folders         []json.RawMessage `json:"folders"`
		EncryptedAppKey string            `json:"encryptedAppKey"`
	}
	if err := json.Unmarshal(body, &response); err != nil || response == nil {
		return nil, errors.New(invalidResponse)
	}
	if response.EncryptedAppKey != "" {
		return nil, errors.New("the application bind did not complete")
	}

	appKey := decodeBase64NoLog(c.Config.Get(KEY_APP_KEY))
	folders := make(map[string]recordWriteFolder, len(uids))
	for _, raw := range response.Folders {
		var entry struct {
			UID  string          `json:"folderUid"`
			Data json.RawMessage `json:"data"`
			Key  json.RawMessage `json:"folderKey"`
		}
		if err := json.Unmarshal(raw, &entry); err != nil {
			return nil, errors.New(invalidResponse)
		}
		uid := strings.TrimSpace(entry.UID)
		if uid == "" {
			return nil, errors.New(invalidResponse)
		}
		if !slices.Contains(uids, uid) {
			continue
		}
		var marker string
		if len(entry.Data) > 0 && json.Unmarshal(entry.Data, &marker) != nil {
			return nil, errors.New(invalidResponse)
		}
		var encodedKey string
		var key []byte
		if len(entry.Key) > 0 && json.Unmarshal(entry.Key, &encodedKey) == nil && encodedKey != "" {
			key, _ = Decrypt(decodeBase64NoLog(encodedKey), appKey)
		}
		addRecordWriteFolder(folders, uid, recordWriteFolder{key: key, isDrive: marker != ""})
	}
	return folders, nil
}

// foldersForRecordWrite resolves the folder type before a record create.
func (c *SecretsManager) foldersForRecordWrite(folders []*KeeperFolder, folderUid, subFolderUid string) (map[string]recordWriteFolder, error) {
	// Finish a first bind even if the caller supplied the folder keys.
	if len(folders) == 0 || c.bindPending() || strings.TrimSpace(c.Config.Get(KEY_APP_KEY)) == "" {
		read, _, err := c.getFolderList(false, true)
		if err != nil {
			return nil, err
		}
		if len(folders) == 0 {
			folders = read.folders
		}
	}

	wanted := []string{folderUid}
	targetUid := folderUid
	if subFolderUid != "" && subFolderUid != folderUid {
		targetUid = subFolderUid
		wanted = append(wanted, subFolderUid)
	}
	resolved := make(map[string]recordWriteFolder, len(wanted))
	for _, f := range folders {
		if f != nil && slices.Contains(wanted, f.FolderUid) {
			checkRoot := f.ParentUid == "" && !f.IsDrive
			// UseGcm can be false when the root has no data. Only readable
			// CBC data confirms a classic root.
			addRecordWriteFolder(resolved, f.FolderUid, recordWriteFolder{
				key:             f.FolderKey,
				isDrive:         f.IsDrive,
				typeUnconfirmed: checkRoot && (f.UseGcm || !f.hasData),
				gcmRoot:         checkRoot && f.UseGcm,
			})
		}
	}
	// A known NSF target uses only its own key.
	if target := resolved[targetUid]; target.isDrive && target.key != nil {
		return resolved, nil
	}
	if !slices.ContainsFunc(wanted, func(uid string) bool {
		folder := resolved[uid]
		return folder.key == nil || folder.typeUnconfirmed
	}) {
		return resolved, nil
	}
	live, err := c.lookupRecordWriteFolders(wanted)
	if err != nil {
		return nil, err
	}
	for _, uid := range wanted {
		folder := resolved[uid]
		if entry, listed := live[uid]; listed {
			// A listed classic folder can use the key from get_folders if
			// its live key is missing. An NSF entry must use its own key.
			if entry.isDrive || !folder.isDrive {
				if !entry.isDrive && entry.key == nil {
					entry.key = folder.key
				}
				resolved[uid] = entry
			}
		} else if folder.gcmRoot {
			// get_secret lists empty classic roots but not empty NSF
			// roots. An unlisted AES-GCM root is an empty NSF folder.
			resolved[uid] = recordWriteFolder{key: folder.key, isDrive: true}
		}
	}
	return resolved, nil
}

// findWriteFolder returns whether a new record in folderUid and subFolderUid takes the NSF body, and
// the key that wraps the record key. The server takes the NSF path when the target folder (the
// subfolder, or folderUid when there is no subfolder) is NSF, and that path uses the key of the
// target folder. The classic path uses the key of the shared folder folderUid. The error names the
// UID only.
func findWriteFolder(folders map[string]recordWriteFolder, folderUid, subFolderUid string) (isDrive bool, key []byte, err error) {
	targetUid := subFolderUid
	if targetUid == "" {
		targetUid = folderUid
	}
	notFound := func(uid string) error {
		return fmt.Errorf("unable to create record - folder key for %s not found", uid)
	}
	unconfirmed := func(uid string) error {
		return fmt.Errorf("unable to create record - cannot confirm the type of folder %s", uid)
	}
	target := folders[targetUid]
	if target.isDrive {
		if target.key == nil {
			return false, nil, notFound(targetUid)
		}
		return true, target.key, nil
	}
	if target.typeUnconfirmed {
		return false, nil, unconfirmed(targetUid)
	}
	shared := folders[folderUid]
	if shared.key == nil {
		return false, nil, notFound(folderUid)
	}
	if shared.typeUnconfirmed {
		return false, nil, unconfirmed(folderUid)
	}
	if shared.isDrive {
		// An NSF folder holds only NSF folders, so the target is an NSF folder that the lookup did not find.
		return false, nil, notFound(targetUid)
	}
	return false, shared.key, nil
}

func (c *SecretsManager) GetSecretsByTitle(recordTitle string) (records []*Record, err error) {
	if records, err := c.GetSecrets([]string{}); err != nil {
		return nil, err
	} else {
		return FindSecretsByTitle(recordTitle, records), nil
	}
}

func (c *SecretsManager) GetSecretByTitle(recordTitle string) (record *Record, err error) {
	if records, err := c.GetSecrets([]string{}); err != nil {
		return nil, err
	} else {
		return FindSecretByTitle(recordTitle, records), nil
	}
}

func FindSecretByTitle(recordTitle string, records []*Record) *Record {
	for _, r := range records {
		if r.Title() == recordTitle {
			return r
		}
	}
	return nil
}

func FindSecretsByTitle(recordTitle string, records []*Record) []*Record {
	recordsByTitle := []*Record{}
	for _, r := range records {
		if r.Title() == recordTitle {
			recordsByTitle = append(recordsByTitle, r)
		}
	}
	return recordsByTitle
}

func (c *SecretsManager) Save(record *Record) (err error) {
	return c.updateSecret(record, UpdateOptions{TransactionTypeNone, nil})
}

// SaveBeginTransaction requires corresponding call to CompleteTransaction to either commit or rollback
func (c *SecretsManager) SaveBeginTransaction(record *Record, transactionType UpdateTransactionType) (err error) {
	return c.updateSecret(record, UpdateOptions{transactionType, nil})
}

// SaveWithOptions transactions require corresponding call to CompleteTransaction to either commit or rollback
func (c *SecretsManager) SaveWithOptions(record *Record, updateOptions UpdateOptions) (err error) {
	return c.updateSecret(record, updateOptions)
}

func (c *SecretsManager) updateSecret(record *Record, updateOptions UpdateOptions) (err error) {
	// Save updated secret values
	if record == nil {
		return errors.New("update secret - missing record data")
	}

	klog.Info("Updating record uid: " + record.Uid)
	payload, err := c.prepareUpdatePayload(record, &updateOptions)
	if err != nil {
		return err
	}

	_, err = c.PostQuery("update_secret", payload)
	return err
}

func (c *SecretsManager) CompleteTransaction(recordUid string, rollback bool) (err error) {
	payload, err := c.prepareCompleteTransactionPayload(recordUid)
	if err != nil {
		return err
	}

	route := "finalize_secret_update"
	if rollback {
		route = "rollback_secret_update"
	}

	_, err = c.PostQuery(route, payload)
	return err
}

func (c *SecretsManager) UploadFilePath(record *Record, filePath string) (uid string, err error) {
	// Upload file using provided file path
	if fileToUpload, err := GetFileForUpload(filePath, "", "", ""); err != nil {
		return "", err
	} else {
		return c.UploadFile(record, fileToUpload)
	}
}

func (c *SecretsManager) UploadFile(record *Record, file *KeeperFileUpload) (uid string, err error) {
	if record == nil {
		return "", errors.New("UploadFile - missing record data")
	} else if file == nil {
		return "", errors.New("UploadFile - missing file upload data")
	}

	klog.Info(fmt.Sprintf("Uploading file: %s to record UID: %s", file.Name, record.Uid))
	klog.Debug(fmt.Sprintf("Preparing upload payload. Record UID: [%s], file name: [%s], file size: [%d]", record.Uid, file.Name, len(file.Data)))
	payload, encryptedFileData, err := c.prepareFileUploadPayload(record, file)
	if err != nil {
		return "", err
	}

	klog.Debug("Sending file metadata")
	responseData, err := c.PostQuery("add_file", payload)
	if err != nil {
		return "", err
	}

	response, err := AddFileResponseFromJson(string(responseData))
	if err != nil {
		return "", err
	}

	klog.Debug(fmt.Sprintf("Uploading file data. Upload URL: [%s], file name: [%s], encrypted file size: [%d]", response.Url, file.Name, len(encryptedFileData)))
	if err := c.fileUpload(response.Url, response.Parameters, response.SuccessStatusCode, encryptedFileData); err != nil {
		return "", err
	}

	return payload.FileRecordUid, nil
}

func (c *SecretsManager) fileUpload(url, parameters string, successStatusCode int, fileData []byte) error {
	body := new(bytes.Buffer)
	w := multipart.NewWriter(body)

	var jsParams map[string]string
	err := json.Unmarshal([]byte(parameters), &jsParams)
	if err != nil {
		return err
	}
	for key, val := range jsParams {
		if err := w.WriteField(key, val); err != nil {
			return err
		}
	}

	fw, err := w.CreateFormFile("file", "")
	if err != nil {
		return err
	}
	if _, err = fw.Write(fileData); err != nil {
		return err
	}

	// create terminating boundary
	if err := w.Close(); err != nil {
		return err
	}

	rq, err := http.NewRequest("POST", url, body)
	if err != nil {
		return err
	}

	rq.Header.Set("Content-Type", w.FormDataContentType())

	// Use Context.Transport for test mocking, otherwise use getTransport
	var tr http.RoundTripper
	if c.context != nil && *c.context != nil && (*c.context).Transport != nil {
		tr = (*c.context).Transport
	} else {
		transport, err := getTransport(c.ProxyUrl, c.VerifySslCerts)
		if err != nil {
			return err
		}
		tr = transport
	}
	client := &http.Client{Transport: tr}

	rs, err := client.Do(rq)
	if err != nil {
		return err
	}
	defer rs.Body.Close()

	if rs.StatusCode != successStatusCode {
		return fmt.Errorf("upload failed, status code %v", rs.StatusCode)
	}

	// PostResponse XML is ignored - verify status code for success
	// rs.Header["Content-Type"][0] == "application/xml"
	rsBody, err := io.ReadAll(rs.Body)
	if err != nil {
		return err
	}
	if len(rsBody) == 0 {
		return fmt.Errorf("upload failed - XML response was expected but not received")
	}
	klog.Debug(fmt.Sprintf("Finished uploading file data. Status code: %d, response data: %s", rs.StatusCode, string(rsBody)))

	return nil
}

// DeleteSecrets deletes records with the given UIDs. A UID can have more than
// one result. The status for that UID shows a failure if the server reports one.
func (c *SecretsManager) DeleteSecrets(recordUids []string) (statuses map[string]string, err error) {
	statuses = map[string]string{}
	if len(recordUids) == 0 {
		return statuses, nil
	}

	payload, err := c.prepareDeletePayload(recordUids)
	if err != nil {
		return statuses, err
	}

	resp, err := c.PostQuery("delete_secret", payload)
	if err != nil {
		return statuses, err
	}

	if respJson := string(resp); respJson != "" {
		dsr, err := DeleteSecretsResponseFromJson(respJson)
		if err != nil {
			return statuses, err
		}
		if dsr != nil && len(dsr.Records) > 0 {
			for _, v := range dsr.Records {
				if _, reported := statuses[v.RecordUid]; reported && v.ResponseCode == "ok" {
					continue
				}
				message := v.ResponseCode
				if v.ErrorMessage != "" {
					message += ": " + v.ErrorMessage
				}
				statuses[v.RecordUid] = message
				// Success - "UID": "ok", Error - "UID": "code: description"
			}
		}
	}

	return statuses, err
}

// CreateSecret creates new record from a cloned record found by NewRecord
// and the new record will be placed into the same shared folder as the original
func (c *SecretsManager) CreateSecret(record *Record) (recordUid string, err error) {
	// Records shared directly to the application cannot be used as template records
	// only records in a shared folder (shared to the application) should be used as templates
	if strings.TrimSpace(record.folderUid) == "" || len(record.folderKeyBytes) == 0 {
		return "", fmt.Errorf("record %s is not in a shared folder - cannot create secret", record.Uid)
	}

	createOptions := CreateOptions{FolderUid: record.folderUid}
	var payload *CreatePayload
	if record.IsDrive {
		payload, err = c.prepareCreateDrivePayload(record, createOptions, record.folderKeyBytes)
	} else {
		payload, err = c.prepareCreatePayload(record, createOptions, record.folderKeyBytes)
	}
	if err != nil {
		return "", err
	}

	_, err = c.PostQuery("create_secret", payload)
	return payload.RecordUid, err
}

// CreateSecretWithRecordData creates new record using recordUID, folderUID and record data provided
// Note: if param recUid is empty - new auto generated record UID will be used
func (c *SecretsManager) CreateSecretWithRecordData(recUid, folderUid string, recordData *RecordCreate) (recordUid string, err error) {
	return c.CreateSecretWithRecordDataUidAndOptions(recUid, &CreateOptions{FolderUid: folderUid}, recordData, nil)
}

// CreateSecretWithRecordDataAndOptions creates new record using CreateOptions and record data provided
func (c *SecretsManager) CreateSecretWithRecordDataAndOptions(createOptions *CreateOptions, recordData *RecordCreate, folders []*KeeperFolder) (recordUid string, err error) {
	return c.CreateSecretWithRecordDataUidAndOptions("", createOptions, recordData, folders)
}

// CreateSecretWithRecordDataUidAndOptions creates new record using the UID, CreateOptions and record data provided
func (c *SecretsManager) CreateSecretWithRecordDataUidAndOptions(recUid string, createOptions *CreateOptions, recordData *RecordCreate, folders []*KeeperFolder) (recordUid string, err error) {
	if recordData == nil || recordData.RecordType == "" {
		return "", errors.New("new record data has to be a valid 'RecordCreate' object")
	}
	if createOptions == nil || strings.TrimSpace(createOptions.FolderUid) == "" {
		return "", errors.New("unable to create record - missing folder UID")
	}

	resolved, err := c.foldersForRecordWrite(folders, createOptions.FolderUid, createOptions.SubFolderUid)
	if err != nil {
		return "", err
	}
	isDrive, folderKey, err := findWriteFolder(resolved, createOptions.FolderUid, createOptions.SubFolderUid)
	if err != nil {
		return "", err
	}

	folder := &Folder{key: folderKey, uid: createOptions.FolderUid, IsDrive: isDrive}
	record := NewRecordFromRecordDataWithUid(recUid, recordData, folder)
	if record == nil {
		return "", errors.New("failed to create new record from record data")
	}

	var payload *CreatePayload
	if isDrive {
		payload, err = c.prepareCreateDrivePayload(record, *createOptions, folderKey)
	} else {
		payload, err = c.prepareCreatePayload(record, *createOptions, folderKey)
	}
	if err != nil {
		return "", err
	}

	_, err = c.PostQuery("create_secret", payload)
	return payload.RecordUid, err
}

// CreateFolder creates a folder in a classic shared folder.
// It reads the current folder tree and key, even if the caller supplies folders.
//
// createOptions.FolderUid must identify the shared root.
// createOptions.SubFolderUid can identify a subfolder at any depth under that root.
// If SubFolderUid is empty, CreateFolder creates the folder under FolderUid.
func (c *SecretsManager) CreateFolder(createOptions CreateOptions, folderName string, folders []*KeeperFolder) (folderUid string, err error) {
	sharedUid := createOptions.FolderUid
	if sharedUid == "" {
		return "", errors.New("Unable to create folder - a shared folder UID is required")
	}
	targetUid := createOptions.SubFolderUid
	if targetUid == "" {
		targetUid = sharedUid
	}
	if hasDriveFolder(folders, sharedUid, targetUid) {
		return "", errors.New(createFolderRefused)
	}
	listing, parents, err := c.getFolderList(false, true)
	if err != nil {
		return "", err
	}
	if folderRootUid(parents, targetUid) != sharedUid {
		return "", errors.New("Unable to create folder - cannot verify the path to the shared folder")
	}
	if err := c.requireClassicRoot(listing.folders, sharedUid, createFolderRefused); err != nil {
		return "", err
	}

	folder := findKeeperFolder(listing.folders, sharedUid)
	if folder == nil || len(folder.FolderKey) == 0 {
		return "", errors.New("Unable to create folder - folder key for " + sharedUid + " not found")
	}

	payload, err := c.prepareCreateFolderPayload(createOptions, folderName, folder.FolderKey)
	if err != nil {
		return "", err
	}

	if _, err = c.PostQuery("create_folder", payload); err != nil {
		return "", err
	}

	return payload.FolderUid, nil
}

// The SDK writes classic folders only. The refusal text names no UID, name or key.
const (
	createFolderRefused = "Unable to create folder - the SDK cannot create a folder in an NSF (Keeper Drive) folder."
	updateFolderRefused = "Unable to update folder - the SDK cannot update an NSF (Keeper Drive) folder."
)

func hasDriveFolder(folders []*KeeperFolder, uids ...string) bool {
	for _, folder := range folders {
		if folder != nil && folder.IsDrive && slices.Contains(uids, folder.FolderUid) {
			return true
		}
	}
	return false
}

func findKeeperFolder(folders []*KeeperFolder, uid string) *KeeperFolder {
	for _, folder := range folders {
		if folder != nil && folder.FolderUid == uid {
			return folder
		}
	}
	return nil
}

// folderRootUid returns an empty UID if the chain is incomplete, conflicts, or has a cycle.
func folderRootUid(parents map[string]folderParent, folderUid string) string {
	// A valid chain cannot visit more folders than the map contains.
	for remaining := len(parents); remaining > 0; remaining-- {
		parent, found := parents[folderUid]
		if !found || parent.invalid {
			return ""
		}
		if parent.uid == "" {
			return folderUid
		}
		folderUid = parent.uid
	}
	return ""
}

type folderRootKind uint8

const (
	folderRootUnknown folderRootKind = iota
	folderRootClassic
	folderRootDrive
)

// classifyFolderRoots checks roots from the current get_folders response. A readable
// CBC root is classic. An AES-GCM root or a root with no readable data needs a type check.
func (c *SecretsManager) classifyFolderRoots(folders []*KeeperFolder, roots []string) (map[string]folderRootKind, error) {
	kinds := make(map[string]folderRootKind, len(roots))
	var pending []string
	for _, uid := range roots {
		if _, seen := kinds[uid]; seen {
			continue
		}
		folder := findKeeperFolder(folders, uid)
		if folder != nil && folder.ParentUid == "" && !folder.UseGcm && folder.hasData {
			kinds[uid] = folderRootClassic
		} else {
			kinds[uid] = folderRootUnknown
			pending = append(pending, uid)
		}
	}
	if len(pending) == 0 {
		return kinds, nil
	}

	payload, err := c.prepareGetPayload(QueryOptions{FoldersFilter: pending})
	if err != nil {
		return nil, err
	}
	if payload.PublicKey != "" {
		return nil, errors.New("unable to check folder type: app key is missing from the storage")
	}
	// This read must be current. The get_secret cache has one slot for all filters.
	body, err := c.postQuery("get_secret", payload, queryCacheOff)
	if err != nil {
		return nil, fmt.Errorf("unable to check folder type: %w", err)
	}

	// Read the folder markers only. No record or folder key data is necessary.
	var response *struct {
		Folders []struct {
			UID  string          `json:"folderUid"`
			Data json.RawMessage `json:"data"`
		} `json:"folders"`
		EncryptedAppKey string `json:"encryptedAppKey"`
	}
	const invalidResponse = "invalid get_secret response when checking folder type"
	if err := json.Unmarshal(body, &response); err != nil || response == nil {
		return nil, errors.New(invalidResponse)
	}
	if response.EncryptedAppKey != "" {
		return nil, errors.New("the application bind did not complete")
	}
	for _, entry := range response.Folders {
		if strings.TrimSpace(entry.UID) == "" {
			return nil, errors.New(invalidResponse)
		}
		if !slices.Contains(pending, entry.UID) {
			continue
		}
		var data string
		if len(entry.Data) > 0 && json.Unmarshal(entry.Data, &data) != nil {
			return nil, errors.New(invalidResponse)
		}
		if data != "" {
			kinds[entry.UID] = folderRootDrive
		} else if kinds[entry.UID] != folderRootDrive {
			kinds[entry.UID] = folderRootClassic
		}
	}
	return kinds, nil
}

func (c *SecretsManager) requireClassicRoot(folders []*KeeperFolder, uid, refusal string) error {
	kinds, err := c.classifyFolderRoots(folders, []string{uid})
	if err != nil {
		return err
	}
	switch kinds[uid] {
	case folderRootClassic:
		return nil
	case folderRootDrive:
		return errors.New(refusal)
	default:
		return fmt.Errorf("unable to verify the type of folder %s", uid)
	}
}

func findFolderToUpdate(folders []*KeeperFolder, folderUid string) (*KeeperFolder, error) {
	for _, fldr := range folders {
		if fldr != nil && fldr.FolderUid == folderUid && len(fldr.FolderKey) > 0 {
			return fldr, nil
		}
	}
	return nil, errors.New("Unable to update folder - folder key for " + folderUid + " not found")
}

// UpdateFolder changes the folder name. It reads the current folder tree and data before the update.
// If folders is not empty, it must contain the target folder and its key.
func (c *SecretsManager) UpdateFolder(folderUid, folderName string, folders []*KeeperFolder) (err error) {
	if hasDriveFolder(folders, folderUid) {
		return errors.New(updateFolderRefused)
	}
	if folderUid == "" {
		return errors.New("Unable to update folder - a folder UID is required")
	}
	if len(folders) > 0 {
		if _, err := findFolderToUpdate(folders, folderUid); err != nil {
			return err
		}
	}
	listing, parents, err := c.getFolderList(true, true)
	if err != nil {
		return err
	}
	root := folderRootUid(parents, folderUid)
	if root == "" {
		return errors.New("Unable to update folder - cannot verify the path to the shared folder")
	}
	if err := c.requireClassicRoot(listing.folders, root, updateFolderRefused); err != nil {
		return err
	}
	folder, err := findFolderToUpdate(listing.folders, folderUid)
	if err != nil {
		return err
	}
	data := listing.metadata[folder]
	if data == nil {
		return errors.New("Unable to update folder - complete folder data for " + folderUid + " not found")
	}

	payload, err := c.prepareUpdateFolderPayload(folderUid, folderName, folder.FolderKey, folder.UseGcm, data)
	if err != nil {
		return err
	}

	_, err = c.PostQuery("update_folder", payload)
	return err
}

// splitDeleteTargets keeps subfolders of confirmed classic roots in the caller's order.
// It does not need to decrypt a subfolder to check its parent links.
func (c *SecretsManager) splitDeleteTargets(folderUids []string, folders []*KeeperFolder, parents map[string]folderParent) (allowed []string, local map[string]string, err error) {
	rootOf := make(map[string]string, len(folderUids))
	var roots []string
	for _, uid := range folderUids {
		if _, seen := rootOf[uid]; seen {
			continue
		}
		root := folderRootUid(parents, uid)
		rootOf[uid] = root
		if root != "" {
			roots = append(roots, root)
		}
	}
	kinds, err := c.classifyFolderRoots(folders, roots)
	if err != nil {
		return nil, nil, err
	}

	local = map[string]string{}
	for _, uid := range folderUids {
		root := rootOf[uid]
		switch {
		case kinds[root] != folderRootClassic:
			local[uid] = "doesnt_exist: Folder [" + uid + "] is either not associated with this device, has already been deleted, or doesn't exist"
		case root == uid:
			local[uid] = "access_denied: Folder [" + uid + "] is a shared folder and cannot be deleted"
		default:
			allowed = append(allowed, uid)
		}
	}
	return allowed, local, nil
}

// DeleteFolder removes the selected folders.
// Use forceDeletion flag to remove non-empty folders
// Note! When using forceDeletion avoid sending parent with its children folder UIDs.
// Depending on the delete order you may get an error ex. if parent force-deleted child first.
// There's no guarantee that list will always be processed in FIFO order.
// Note! Any folders UIDs missing from the vault or not shared to the KSM Application
// will not result in error.
//
// The SDK deletes only subfolders of confirmed classic shared folders.
// It returns access_denied for confirmed classic roots.
// It returns doesnt_exist for NSF folders and folders it cannot verify.
// If a read fails, DeleteFolder returns the error and deletes nothing.
func (c *SecretsManager) DeleteFolder(folderUids []string, forceDeletion bool) (statuses map[string]string, err error) {
	statuses = map[string]string{}
	if len(folderUids) == 0 {
		return statuses, nil
	}

	listing, parents, err := c.getFolderList(false, true)
	if err != nil {
		return statuses, err
	}
	allowed, local, err := c.splitDeleteTargets(folderUids, listing.folders, parents)
	if err != nil {
		return statuses, err
	}
	for uid, status := range local {
		statuses[uid] = status
	}
	if len(allowed) == 0 {
		return statuses, nil
	}
	folderUids = allowed

	payload, err := c.prepareDeleteFolderPayload(folderUids, forceDeletion)
	if err != nil {
		return statuses, err
	}

	resp, err := c.PostQuery("delete_folder", payload)
	if err != nil {
		return statuses, err
	}

	if respJson := string(resp); respJson != "" {
		dsr, err := DeleteFoldersResponseFromJson(respJson)
		if err != nil {
			return statuses, err
		}
		if dsr != nil && len(dsr.Folders) > 0 {
			for _, v := range dsr.Folders {
				message := v.ResponseCode
				if v.ErrorMessage != "" {
					message += ": " + v.ErrorMessage
				}
				statuses[v.FolderUid] = message
				// Success - "UID": "ok", Error - "UID": "code: description"
			}
		}
	}

	return statuses, err
}

// Legacy notation
func (c *SecretsManager) extractNotation(records []*Record, parsedNotation []*NotationSection) (fieldValue []interface{}, err error) {
	fieldValue = []interface{}{}

	recordToken := "" // UID or Title
	recordTokenIsValid := parsedNotation[1] != nil && parsedNotation[1].IsPresent && parsedNotation[1].Text != nil
	if recordTokenIsValid {
		recordToken = parsedNotation[1].Text.Text
	} else {
		return fieldValue, fmt.Errorf("invalid notation - missing record UID or Title")
	}

	matchingRecords := []*Record{}
	for _, r := range records {
		if recordToken == r.Uid || recordToken == r.Title() {
			matchingRecords = append(matchingRecords, r)
		}
	}

	if len(matchingRecords) < 1 {
		return fieldValue, fmt.Errorf("notation error - no records match record '%s'", recordToken)
	}
	if len(matchingRecords) > 1 {
		klog.Warning(fmt.Sprintf("notation warning - multiple records match record '%s'. Notation will inspect only the first record!", recordToken))
	}

	record := matchingRecords[0]

	selector := "" // type|title|notes or file|field|custom_field
	if parsedNotation[2].IsPresent && parsedNotation[2].Text != nil {
		selector = parsedNotation[2].Text.Text
	}
	if selector == "" {
		return fieldValue, fmt.Errorf("invalid notation - missing selector (type|title|notes or file|field|custom_field)")
	}

	parameter := ""
	index1 := ""
	index2 := ""
	if parsedNotation[2] != nil && parsedNotation[2].IsPresent {
		if parsedNotation[2].Parameter != nil {
			parameter = parsedNotation[2].Parameter.Text
		}
		if parsedNotation[2].Index1 != nil {
			index1 = parsedNotation[2].Index1.Text
		}
		if parsedNotation[2].Index2 != nil {
			index2 = parsedNotation[2].Index2.Text
		}
	}
	// legacy compat mode
	if parsedNotation[2].Index1 == nil && parsedNotation[2].Index2 == nil {
		index1 = "0" // ex. UID/field/name -> name[0]
	} else if index2 != "" && (parsedNotation[2].Index1 == nil || parsedNotation[2].Index1.RawText == "[]") {
		index1 = "0" // ex. UID/field/name[fist] -> name[0][first]
	}

	var iValue []interface{}
	switch strings.ToLower(selector) {
	case "type":
		return []interface{}{record.Type()}, nil
	case "title":
		return []interface{}{record.Title()}, nil
	case "notes":
		return []interface{}{record.Notes()}, nil
	case "file":
		if parameter == "" {
			return fieldValue, fmt.Errorf("notation error - missing required parameter: filename or file UID for files in record '%s'", recordToken)
		}
		if len(record.Files) < 1 {
			return fieldValue, fmt.Errorf("notation error - record '%s' has no file attachments", recordToken)
		}

		files := []*KeeperFile{}
		for _, f := range record.Files {
			if parameter == f.Name || parameter == f.Title || parameter == f.Uid {
				files = append(files, f)
			}
		}
		// file searches do not use indexes and rely on unique file names or fileUid
		if len(files) > 1 {
			klog.Warning(fmt.Sprintf("notation warning - record '%s' has multiple files matching the search criteria '%s'. Notation will return only the first file!", recordToken, parameter))
		}
		if len(files) < 1 {
			return fieldValue, fmt.Errorf("notation error - record '%s' has no files matching the search criteria '%s'", recordToken, parameter)
		}
		contents := files[0].GetFileData()
		fieldValue = append(fieldValue, contents)
		return fieldValue, nil
	case "field", "custom_field":
		if parsedNotation[2].Parameter == nil {
			return fieldValue, fmt.Errorf("notation error - missing required parameter for the field (type or label): ex. /field/type or /custom_field/MyLabel")
		}
		fieldSection := FieldSectionCustom
		if strings.ToLower(selector) == "field" {
			fieldSection = FieldSectionFields
		}
		flds := record.GetFieldsByMask(parameter, FieldTokenBoth, fieldSection)
		if len(flds) > 1 {
			klog.Warning(fmt.Sprintf("notation warning - record '%s' has multiple fields matching the search criteria '%s'. Notation will return only the first field!", recordToken, parameter))
		}
		if len(flds) < 1 {
			return fieldValue, fmt.Errorf("notation error - record '%s' has no fields matching the search criteria '%s'", recordToken, parameter)
		}
		field := flds[0]
		iValue, _ = field["value"].([]interface{})
		// fieldType, _ = field["type"].(string)
	default:
		return fieldValue, fmt.Errorf("invalid notation - unexpected selector '%s'", selector)
	}

	idx, err := strconv.ParseInt(index1, 10, 32)
	if err != nil || idx < 0 {
		idx = -1 // full value
	}
	// valid only if [] or missing - ex. /field/phone or /field/phone[]
	if idx == -1 &&
		!(parsedNotation[2] == nil || parsedNotation[2].Index1 == nil ||
			parsedNotation[2].Index1.RawText == "" ||
			parsedNotation[2].Index1.RawText == "[]") {
		return fieldValue, fmt.Errorf("notation error - Invalid field index '%d'", idx)
	}

	if idx >= 0 { // return single value (by index)
		if len(iValue) == 0 {
			return fieldValue, nil
		}
		if len(iValue) > int(idx) {
			iVal := iValue[idx]
			retMap, mapOk := iVal.(map[string]interface{})
			if mapOk && strings.TrimSpace(index2) != "" {
				if val, ok := retMap[index2]; ok {
					fieldValue = append(fieldValue, val)
				} else {
					return fieldValue, fmt.Errorf("cannot find the dictionary key %s in the value ", index2)
				}
			} else {
				fieldValue = append(fieldValue, iVal)
			}
			if len(fieldValue) > 0 {
				if strValue, ok := fieldValue[0].(string); ok {
					fieldValue = []interface{}{strValue}
				} else if mapValue, ok := fieldValue[0].(map[string]interface{}); ok {
					if v, ok := mapValue["value"].([]interface{}); ok {
						if len(v) > 0 {
							fieldValue = []interface{}{fmt.Sprintf("%v", v[0])}
						} else {
							fieldValue = []interface{}{""}
						}
					}
				}
			}
		} else {
			return fieldValue, fmt.Errorf("notation error - Field index out of bounds %d >= %d for field %s", idx, len(iValue), parameter)
		}
	} else { // return full value
		fieldValue = iValue
	}

	return fieldValue, nil
}

func (c *SecretsManager) FindNotation(records []*Record, notation string) (fieldValue []interface{}, err error) {
	parsedNotation, err := ParseNotation(notation) // prefix, record, selector, footer
	if err != nil || len(parsedNotation) < 3 {
		return []interface{}{}, fmt.Errorf("invalid notation '%s'", notation)
	}

	return c.extractNotation(records, parsedNotation)
}

func (c *SecretsManager) GetNotation(notation string) (fieldValue []interface{}, err error) {
	/*
		Simple string notation to get a value

		* A system of figures or symbols used in a specialized field to represent numbers, quantities, tones,
			or values.

		<uid|title>/<type|title|notes>
		<uid|title>/file/<filename|fileUID>
		<uid|title>/<field|custom_field>/<type|label>[INDEX][PROPERTY]
		Record title, field label, filename sections need to escape the delimiters /[]\ -> \/ \[ \] \\


		Example:

			RECORD_UID/field/password                => MyPassword
			RECORD_UID/field/password[0]             => MyPassword
			RECORD_UID/field/password[]              => ["MyPassword"]
			RECORD_UID/custom_field/name[first]      => John
			RECORD_UID/custom_field/name[last]       => Smith
			RECORD_UID/custom_field/phone[0][number] => "555-5555555"
			RECORD_UID/custom_field/phone[1][number] => "777-7777777"
			RECORD_UID/custom_field/phone[]          => [{"number": "555-555...}, { "number": "777.....}]
			RECORD_UID/custom_field/phone[0]         => [{"number": "555-555...}]
	*/

	result := []interface{}{}
	parsedNotation, err := ParseNotationInLegacyMode(notation) // prefix, record, selector, footer
	if err != nil || len(parsedNotation) < 3 {
		return result, fmt.Errorf("invalid notation '%s'", notation)
	}

	recordToken := "" // UID or Title
	recordTokenIsValid := parsedNotation[1] != nil && parsedNotation[1].IsPresent && parsedNotation[1].Text != nil
	if recordTokenIsValid {
		recordToken = parsedNotation[1].Text.Text
	} else {
		return result, fmt.Errorf("invalid notation '%s', missing record UID or Title", notation)
	}

	// to minimize traffic - if it looks like a Record UID try to pull a single record
	records := []*Record{}
	if matched, err := regexp.MatchString(`^[A-Za-z0-9_-]{22}$`, recordToken); err == nil && matched {
		if secrets, err := c.GetSecrets([]string{recordToken}); err != nil {
			return result, err
		} else if len(secrets) > 1 {
			// Remove duplicate UIDs - shortcuts/linked records both shared to same KSM App
			seen := make(map[string]bool)
			uniqueSecrets := []*Record{}
			for _, s := range secrets {
				if !seen[s.Uid] {
					seen[s.Uid] = true
					uniqueSecrets = append(uniqueSecrets, s)
				}
			}
			records = uniqueSecrets
		} else {
			records = secrets
		}
	}

	// If RecordUID is not found - pull all records and search by title
	if len(records) < 1 {
		if secrets, err := c.GetSecrets([]string{}); err != nil {
			return result, err
		} else if len(secrets) > 0 {
			for _, r := range secrets {
				if recordToken == r.Title() {
					records = append(records, r)
				}
			}
		}
	}

	if len(records) > 1 {
		return result, fmt.Errorf("notation error - multiple records match record '%s'", recordToken)
	}
	if len(records) < 1 {
		return result, fmt.Errorf("notation error - no records match record '%s'", recordToken)
	}

	return c.extractNotation(records, parsedNotation)
}

// New notation parser/extractor allows to search by title/label and to escape special chars
const EscapeChar = '\\'
const EscapeChars = "/[]\\" // /[]\ -> \/ ,\[, \], \\
// Escape the characters in plaintext sections only - title, label or filename

type ParserTuple struct {
	Text    string // unescaped text
	RawText string // raw text incl. delimiter(s), escape characters etc.
}
type NotationSection struct {
	Section   string       // section name - ex. prefix
	IsPresent bool         // presence flag
	StartPos  int          // section start position in URI
	EndPos    int          // section end position in URI
	Text      *ParserTuple // <unescaped, raw> text
	Parameter *ParserTuple // <field type>|<field label>|<file name>
	Index1    *ParserTuple // numeric index [N] or []
	Index2    *ParserTuple // property index - ex. field/name[0][middle]
}

func NewNotationSection(section string) *NotationSection {
	return &NotationSection{
		Section:   section,
		IsPresent: false,
		StartPos:  -1,
		EndPos:    -1,
		Text:      nil,
		Parameter: nil,
		Index1:    nil,
		Index2:    nil,
	}
}

func ParseSubsection(text string, pos int, delimiters string, escaped bool) (*ParserTuple, error) {
	// raw string excludes start delimiter (if '/') but includes end delimiter or both (if '[',']')
	if text == "" || pos < 0 || pos >= len(text) {
		return nil, nil
	}
	if delimiters == "" || len(delimiters) > 2 {
		return nil, fmt.Errorf("notation parser: Internal error - Incorrect delimiters count. Delimiters: '%s'", delimiters)
	}
	token := ""
	raw := ""
	for pos < len(text) {
		if escaped && EscapeChar == text[pos] {
			// notation cannot end in single char incomplete escape sequence
			// and only escape_chars should be escaped
			if ((pos + 1) >= len(text)) || !strings.Contains(EscapeChars, text[pos+1:pos+2]) {
				return nil, fmt.Errorf("notation parser: Incorrect escape sequence at position %d", pos)
			}
			// copy the properly escaped character
			token += text[pos+1 : pos+2]
			raw += text[pos : pos+2]
			pos += 2
		} else { // escaped == false || EscapeChar != text[pos]
			raw += text[pos : pos+1] // delimiter is included in raw text
			if len(delimiters) == 1 {
				if text[pos] == delimiters[0] {
					break
				} else {
					token += text[pos : pos+1]
				}
			} else { // 2 delimiters
				if raw[0] != delimiters[0] {
					return nil, errors.New("notation parser: Index sections must start with '['")
				}
				if len(raw) > 1 && text[pos] == delimiters[0] {
					return nil, errors.New("notation parser: Index sections do not allow extra '[' inside")
				}
				if !strings.Contains(delimiters, text[pos:pos+1]) {
					token += text[pos : pos+1]
				} else if text[pos] == delimiters[1] {
					break
				}
			}
			pos++
		}
	}
	// if pos >= len(text) {
	// 	pos = len(text) - 1
	// }
	if len(delimiters) == 2 && ((len(raw) < 2 || raw[0] != delimiters[0] || raw[len(raw)-1] != delimiters[1]) ||
		(escaped && raw[len(raw)-2] == EscapeChar)) {
		return nil, errors.New("notation parser: Index sections must be enclosed in '[' and ']'")
	}
	return &ParserTuple{Text: token, RawText: raw}, nil
}

func ParseSection(notation string, section string, pos int) (*NotationSection, error) {
	if notation == "" {
		return nil, errors.New("keeper notation parsing error - missing notation URI")
	}

	sectionName := strings.ToLower(section)
	sections := map[string]struct{}{"prefix": {}, "record": {}, "selector": {}, "footer": {}}
	if _, found := sections[sectionName]; !found {
		return nil, fmt.Errorf("keeper notation parsing error - unknown section: '%s'", sectionName)
	}

	result := NewNotationSection(section)
	result.StartPos = pos

	switch sectionName {
	case "prefix":
		// prefix "keeper://" is not mandatory
		uriPrefix := "keeper://"
		if strings.HasPrefix(strings.ToLower(notation), uriPrefix) {
			result.IsPresent = true
			result.StartPos = 0
			result.EndPos = len(uriPrefix) - 1
			result.Text = &ParserTuple{Text: notation[0:len(uriPrefix)], RawText: notation[0:len(uriPrefix)]}
		}
	case "footer":
		// footer should not be present - used only for verification
		result.IsPresent = (pos < len(notation))
		if result.IsPresent {
			result.StartPos = pos
			result.EndPos = len(notation) - 1
			result.Text = &ParserTuple{Text: notation[pos:], RawText: notation[pos:]}
		}
	case "record":
		// record is always present - either UID or title
		result.IsPresent = (pos < len(notation))
		if result.IsPresent {
			if parsed, _ := ParseSubsection(notation, pos, "/", true); parsed != nil {
				result.StartPos = pos
				result.EndPos = pos + len(parsed.RawText) - 1
				result.Text = parsed
			}
		}
	case "selector":
		// selector is always present - type|title|notes | field|custom_field|file
		result.IsPresent = (pos < len(notation))
		if result.IsPresent {
			if parsed, _ := ParseSubsection(notation, pos, "/", false); parsed != nil {
				result.StartPos = pos
				result.EndPos = pos + len(parsed.RawText) - 1
				result.Text = parsed

				// selector.parameter - <field type>|<field label> | <file name>
				// field/name[0][middle], custom_field/my label[0][middle], file/my file[0]
				longSelectors := map[string]struct{}{"field": {}, "custom_field": {}, "file": {}}
				if _, found := longSelectors[strings.ToLower(parsed.Text)]; found {
					// TODO: File metadata extraction: ex. filename[1][size] - that requires filename to be escaped
					if parsed, _ = ParseSubsection(notation, result.EndPos+1, "[", true); parsed != nil {
						result.Parameter = parsed // <field type>|<field label> | <filename>
						plen := len(parsed.RawText)
						if strings.HasSuffix(parsed.RawText, "[") && !strings.HasSuffix(parsed.RawText, "\\[") {
							plen--
						}
						result.EndPos += plen
						if parsed, _ = ParseSubsection(notation, result.EndPos+1, "[]", true); parsed != nil {
							result.Index1 = parsed // selector.index1 [int] or []
							result.EndPos += len(parsed.RawText)
							if parsed, _ = ParseSubsection(notation, result.EndPos+1, "[]", true); parsed != nil {
								result.Index2 = parsed // selector.index2 [str]
								result.EndPos += len(parsed.RawText)
							}
						}
					}
				}
			}
		}
	default:
		return nil, fmt.Errorf("keeper notation parsing error - unknown section: %s", sectionName)
	}
	return result, nil
}

func ParseNotation(notation string) ([]*NotationSection, error) {
	return parseNotationImpl(notation, false)
}

func ParseNotationInLegacyMode(notation string) ([]*NotationSection, error) {
	return parseNotationImpl(notation, true)
}

func parseNotationImpl(notation string, legacyMode bool) ([]*NotationSection, error) {
	if notation == "" {
		return nil, errors.New("keeper notation is missing or invalid")
	}

	// Notation is either plaintext keeper URI format or URL safe base64 string (UTF8)
	// auto detect format - '/' is not part of base64 URL safe alphabet
	if !strings.Contains(notation, "/") {
		if decodedStr := Base64ToStringSafe(notation); len(decodedStr) > 0 {
			notation = decodedStr
		}
	}

	pos := 0
	// prefix is optional
	prefix, _ := ParseSection(notation, "prefix", 0) // keeper://
	if prefix.IsPresent {
		pos = prefix.EndPos + 1
	}

	// record is required
	record, _ := ParseSection(notation, "record", pos) // <UID> or <Title>
	if record.IsPresent {
		pos = record.EndPos + 1
	} else {
		pos = len(notation)
	}

	// selector is required, indexes are optional
	selector, _ := ParseSection(notation, "selector", pos) // type|title|notes | field|custom_field|file
	if selector.IsPresent {
		pos = selector.EndPos + 1
	} else {
		pos = len(notation)
	}

	footer, _ := ParseSection(notation, "footer", pos) // Any text after the last section

	// verify parsed query
	// prefix is optional, record UID/Title and selector are mandatory
	shortSelectors := map[string]struct{}{"type": {}, "title": {}, "notes": {}}
	fullSelectors := map[string]struct{}{"field": {}, "custom_field": {}, "file": {}}
	selectors := map[string]struct{}{"type": {}, "title": {}, "notes": {}, "field": {}, "custom_field": {}, "file": {}}
	if !record.IsPresent || !selector.IsPresent {
		return nil, errors.New("keeper notation URI missing information about the uid, file, field type, or field key")
	}
	selectorText := ""
	if selector.IsPresent && selector.Text != nil {
		selectorText = strings.ToLower(selector.Text.Text)
	}
	if _, found := selectors[selectorText]; !found {
		return nil, errors.New("keeper notation is invalid - bad selector, must be one of (type, title, notes, field, custom_field, file)")
	}
	if _, found := shortSelectors[selectorText]; found && selector.Parameter != nil {
		return nil, errors.New("keeper notation is invalid - selectors (type, title, notes) do not have parameters")
	}
	if _, found := fullSelectors[selectorText]; found {
		if !selector.IsPresent || selector.Parameter == nil {
			return nil, errors.New("keeper notation is invalid - selectors (field, custom_field, file) require parameters")
		}
		if selectorText == "file" && (selector.Index1 != nil || selector.Index2 != nil) {
			return nil, errors.New("keeper notation is invalid - file selectors don't accept indexes")
		}
		if selectorText != "file" && selector.Index1 == nil && selector.Index2 != nil {
			return nil, errors.New("keeper notation is invalid - two indexes required")
		}
		if selector.Index1 != nil {
			if matched, err := regexp.MatchString(`^\[\d*\]$`, selector.Index1.RawText); err != nil || !matched {
				if !legacyMode {
					return nil, errors.New("keeper notation is invalid - first index must be numeric: [n] or []")
				}
				// in legacy mode convert /name[middle] to name[][middle]
				if selector.Index2 == nil {
					selector.Index2 = selector.Index1
					selector.Index1 = &ParserTuple{Text: "", RawText: "[]"}
				}
			}
		}
	}
	if footer.IsPresent {
		return nil, errors.New("keeper notation is invalid - extra characters after last section")
	}

	return []*NotationSection{prefix, record, selector, footer}, nil
}

// TryGetNotationResults returns a string list with all values specified by the notation or empty list on error.
// It simply logs any errors and continue returning an empty string list on error.
func (c *SecretsManager) TryGetNotationResults(notation string) []string {
	if res, err := c.GetNotationResults(notation); err == nil {
		return res
	}
	return []string{}
}

// Notation:
// keeper://<uid|title>/<type|title|notes>
// keeper://<uid|title>/file/<filename|fileUID>
// keeper://<uid|title>/<field|custom_field>/<type|label>[INDEX][PROPERTY]
// Record title, field label, filename sections need to escape the delimiters /[]\ -> \/ \[ \] \\
// The prefix "keeper://" is optional
//
// GetNotationResults returns selection of the value(s) from a single field as a string list.
// Multiple records or multiple fields found results in error.
// Use record UID or unique record titles and field labels so that notation finds a single record/field.
//
// If field has multiple values use indexes - numeric INDEX specifies the position in the value list
// and PROPERTY specifies a single JSON object property to extract (see examples below for usage)
// If no indexes are provided - whole value list is returned (same as [])
// If PROPERTY is provided then INDEX must be provided too - even if it's empty [] which means all
//
// Extracting two or more but not all field values simultaneously is not supported - use multiple notation requests.
//
// Files are returned as URL safe base64 encoded string of the binary content
//
// Note: Integrations and plugins usually return single string value - result[0] or ""
//
// Examples:
//  RECORD_UID/file/filename.ext             => ["URL Safe Base64 encoded binary content"]
//  RECORD_UID/field/url                     => ["127.0.0.1", "127.0.0.2"] or [] if empty
//  RECORD_UID/field/url[]                   => ["127.0.0.1", "127.0.0.2"] or [] if empty
//  RECORD_UID/field/url[0]                  => ["127.0.0.1"] or error if empty
//  RECORD_UID/custom_field/name[first]      => Error, numeric index is required to access field property
//  RECORD_UID/custom_field/name[][last]     => ["Smith", "Johnson"]
//  RECORD_UID/custom_field/name[0][last]    => ["Smith"]
//  RECORD_UID/custom_field/phone[0][number] => "555-5555555"
//  RECORD_UID/custom_field/phone[1][number] => "777-7777777"
//  RECORD_UID/custom_field/phone[]          => ["{\"number\": \"555-555...\"}", "{\"number\": \"777...\"}"]
//  RECORD_UID/custom_field/phone[0]         => ["{\"number\": \"555-555...\"}"]

// GetNotationResults returns a string list with all values specified by the notation or throws an error.
// Use TryGetNotationResults to just log errors and continue returning an empty string list on error.
func (c *SecretsManager) GetNotationResults(notation string) ([]string, error) {
	result := []string{}

	parsedNotation, err := ParseNotation(notation) // prefix, record, selector, footer
	if err != nil || len(parsedNotation) < 3 {
		return nil, fmt.Errorf("invalid notation '%s' - error: %s", notation, err.Error())
	}

	selector := "" // type|title|notes or file|field|custom_field
	if parsedNotation[2].IsPresent && parsedNotation[2].Text != nil {
		selector = parsedNotation[2].Text.Text
	}
	if selector == "" {
		return nil, fmt.Errorf("invalid notation '%s'", notation)
	}

	recordToken := "" // UID or Title
	recordTokenIsValid := parsedNotation[1] != nil && parsedNotation[1].IsPresent && parsedNotation[1].Text != nil
	if recordTokenIsValid {
		recordToken = parsedNotation[1].Text.Text
	} else {
		return nil, fmt.Errorf("invalid notation '%s'", notation)
	}

	// to minimize traffic - if it looks like a Record UID try to pull a single record
	records := []*Record{}
	if matched, err := regexp.MatchString(`^[A-Za-z0-9_-]{22}$`, recordToken); err == nil && matched {
		if secrets, err := c.GetSecrets([]string{recordToken}); err != nil {
			return nil, err
		} else if len(secrets) > 1 {
			// Remove duplicate UIDs - shortcuts/linked records both shared to same KSM App
			seen := make(map[string]bool)
			uniqueSecrets := []*Record{}
			for _, s := range secrets {
				if !seen[s.Uid] {
					seen[s.Uid] = true
					uniqueSecrets = append(uniqueSecrets, s)
				}
			}
			records = uniqueSecrets
		} else {
			records = secrets
		}
	}

	// If RecordUID is not found - pull all records and search by title
	if len(records) < 1 {
		if secrets, err := c.GetSecrets([]string{}); err != nil {
			return nil, err
		} else if len(secrets) > 0 {
			for _, r := range secrets {
				if recordToken == r.Title() {
					records = append(records, r)
				}
			}
		}
	}

	if len(records) > 1 {
		return nil, fmt.Errorf("notation error - multiple records match record '%s'", recordToken)
	}
	if len(records) < 1 {
		return nil, fmt.Errorf("notation error - no records match record '%s'", recordToken)
	}

	record := records[0]
	parameter := ""
	index1 := ""
	index2 := ""
	if parsedNotation[2] != nil && parsedNotation[2].IsPresent {
		if parsedNotation[2].Parameter != nil {
			parameter = parsedNotation[2].Parameter.Text
		}
		if parsedNotation[2].Index1 != nil {
			index1 = parsedNotation[2].Index1.Text
		}
		if parsedNotation[2].Index2 != nil {
			index2 = parsedNotation[2].Index2.Text
		}
	}

	switch strings.ToLower(selector) {
	case "type":
		result = append(result, record.Type())
	case "title":
		result = append(result, record.Title())
	case "notes":
		result = append(result, record.Notes())
	case "file":
		if parameter == "" {
			return nil, fmt.Errorf("notation error - missing required parameter: filename or file UID for files in record '%s'", recordToken)
		}
		if len(record.Files) < 1 {
			return nil, fmt.Errorf("notation error - record '%s' has no file attachments", recordToken)
		}

		files := []*KeeperFile{}
		for _, f := range record.Files {
			if parameter == f.Name || parameter == f.Title || parameter == f.Uid {
				files = append(files, f)
			}
		}
		// file searches do not use indexes and rely on unique file names or fileUid
		if len(files) > 1 {
			return nil, fmt.Errorf("notation error - record '%s' has multiple files matching the search criteria '%s'", recordToken, parameter)
		}
		if len(files) < 1 {
			return nil, fmt.Errorf("notation error - record '%s' has no files matching the search criteria '%s'", recordToken, parameter)
		}
		contents := files[0].GetFileData()
		text := BytesToUrlSafeStr(contents)
		result = append(result, text)
	case "field", "custom_field":
		if parsedNotation[2].Parameter == nil {
			return nil, fmt.Errorf("notation error - missing required parameter for the field (type or label): ex. /field/type or /custom_field/MyLabel")
		}
		fieldSection := FieldSectionCustom
		if strings.ToLower(selector) == "field" {
			fieldSection = FieldSectionFields
		}
		flds := record.GetFieldsByMask(parameter, FieldTokenBoth, fieldSection)
		if len(flds) > 1 {
			return nil, fmt.Errorf("notation error - record '%s' has multiple fields matching the search criteria '%s'", recordToken, parameter)
		}
		if len(flds) < 1 {
			return nil, fmt.Errorf("notation error - record '%s' has no fields matching the search criteria '%s'", recordToken, parameter)
		}

		field := flds[0]
		idx, err := strconv.ParseInt(index1, 10, 32)
		if err != nil || idx < 0 {
			idx = -1 // full value
		}
		// valid only if [] or missing - ex. /field/phone or /field/phone[]
		if idx == -1 &&
			!(parsedNotation[2] == nil || parsedNotation[2].Index1 == nil ||
				parsedNotation[2].Index1.RawText == "" ||
				parsedNotation[2].Index1.RawText == "[]") {
			return nil, fmt.Errorf("notation error - Invalid field index '%d'", idx)
		}
		values := getRawFieldValue(field)
		if values == nil {
			values = []interface{}{}
		}
		if idx >= int64(len(values)) {
			return nil, fmt.Errorf("notation error - Field index out of bounds %d >= %d for field %s", idx, len(values), parameter)
		}
		if idx >= 0 { // single index
			values = values[idx : idx+1]
		}

		fullObjValue := parsedNotation[2] == nil || parsedNotation[2].Index2 == nil ||
			parsedNotation[2].Index2.RawText == "" || parsedNotation[2].Index2.RawText == "[]"
		objPropertyName := index2

		res := []string{}
		for _, fldValue := range values {
			// Do not throw here to allow for ex. field/name[][middle] to pull [middle] only where present
			// NB! Not all properties of a value are always required even when the field is marked as required
			// ex. On a required `name` field only "first" and "last" properties are required but not "middle"
			// so missing property in a field value is not always an error
			if fldValue == nil {
				klog.Error("notation error - Empty field value for field " + parameter) // throw?
			}

			if fullObjValue {
				val := ""
				if strValue, ok := fldValue.(string); ok {
					val = strValue
				} else {
					if jsonStr, err := json.Marshal(fldValue); err == nil {
						val = string(jsonStr)
					} else {
						klog.Error(fmt.Sprintf("notation error - Error converting field value to JSON %v", fldValue))
					}
				}
				res = append(res, val)
			} else if fldValue != nil {
				if objMap, ok := fldValue.(map[string]interface{}); ok {
					if jvalue, found := objMap[objPropertyName]; found {
						val := ""
						if strValue, ok := jvalue.(string); ok {
							val = strValue
						} else {
							if jsonStr, err := json.Marshal(jvalue); err == nil {
								val = string(jsonStr)
							} else {
								klog.Error(fmt.Sprintf("notation error - Error converting field value to JSON %v", jvalue))
							}
						}
						res = append(res, val)
					} else {
						klog.Error(fmt.Sprintf("notation error - value object has no property '%s'", objPropertyName)) // skip
					}
				}
			} else {
				klog.Error(fmt.Sprintf("notation error - Cannot extract property '%s' from null value", objPropertyName))
			}
		}
		if len(res) != len(values) {
			klog.Error(fmt.Sprintf("notation warning - extracted %d out of %d values for '%s' property", len(res), len(values), objPropertyName))
		}
		if len(res) > 0 {
			result = append(result, res...)
		}
	default:
		return nil, fmt.Errorf("invalid notation '%s'", notation)
	}

	return result, nil
}

// getRawFieldValue returns the field's value[] slice
// or nil if "value" key is not in the map or not an array
func getRawFieldValue(field map[string]interface{}) []interface{} {
	if v, found := field["value"]; found {
		if value, ok := v.([]interface{}); ok {
			return value
		}
	}

	return nil
}

var errInvalidProxyURL = errors.New("invalid proxy URL: expected the form scheme://[user:password@]host:port")

// getTransport rejects an invalid explicit proxy URL. The error does not include the URL.
func getTransport(proxyUrl string, VerifySslCerts bool) (*http.Transport, error) {
	var transport *http.Transport

	// If proxyUrl is provided, parse it and set Proxy
	if proxyUrl != "" {
		proxyURL, err := url.Parse(proxyUrl)
		if err != nil || proxyURL.Hostname() == "" {
			return nil, errInvalidProxyURL
		}
		switch proxyURL.Scheme {
		case "http", "https", "socks5", "socks5h":
		default:
			return nil, errInvalidProxyURL
		}
		transport = &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
		}
	} else {
		transport = &http.Transport{
			Proxy: http.ProxyFromEnvironment,
		}
	}

	// If VerifySslCerts is false, set TLSClientConfig to skip certificate verification
	if !VerifySslCerts {
		if transport.TLSClientConfig == nil {
			transport.TLSClientConfig = &tls.Config{}
		}
		transport.TLSClientConfig.InsecureSkipVerify = true
	}

	return transport, nil
}

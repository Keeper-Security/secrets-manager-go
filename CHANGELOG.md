# Changelog

## v1.8.0

* KSM-1056 - The SDK now handles records and folders of NSF (Keeper Drive) folders. `Record`, `Folder` and `KeeperFolder` have a new `IsDrive` field. `GetFolders(core.IncludeNsf())` also returns the NSF folders of the application, with `IsDrive` set. It sends one more `get_secret` request, which downloads every record the application can access. `GetFolders()` without the option is unchanged and marks no folder as NSF. `CreateSecret`, `CreateSecretWithRecordData` and `CreateSecretWithRecordDataAndOptions` write a record into an NSF folder with the body that the server expects for it. Breaking: `CreateFolder()` and `UpdateFolder()` now return an error and send no request for an NSF folder, if the folder list marks the folder as NSF. `DeleteFolder()` now reads the folders first and sends only the folders that have a parent. For a shared folder it returns `access_denied` and for an unknown folder it returns `doesnt_exist`, both with the message the server gives, and it sends no request for them.
* KSM-1048 - Fixed `GetFolders()` failing with "app key is missing from the storage" when called as the first method on a freshly bound application. `GetFolders()` now processes `encryptedAppKey` from the server binding response the same way `GetSecrets()` does, then sends one more request without the public key to finish the bind, so a write right after that first call works.
* KSM-1688 - `GetFolders()` now reads the name of a top-level folder that is encrypted with AES-GCM, including a name the server sends zero-padded to 255 bytes. Such a folder is returned with `UseGcm` set. Top-level folders with AES-CBC names read as before. A top-level folder whose data is neither AES-GCM nor AES-CBC is skipped instead of causing a panic. A top-level folder whose data passes the AES-GCM check but is not valid JSON is returned with an empty name.
* KSM-1870 - Raised the minimum supported Go version from 1.16 to 1.26. Every `go.mod` now declares `go 1.26`, and CI builds and tests against Go 1.26.x and 1.27.x. Go 1.16 through 1.25 are no longer supported. The module path is unchanged.
* KSM-1850 - Fixed `CreateFolder()` writing AES-GCM for a subfolder in a classic shared folder. It now wraps the folder key and encrypts the folder data with AES-CBC again (64-byte wrapped key), so Go SDK 1.7.0 and Keeper Commander can read the new subfolder.
* KSM-1146 - `GetFolders()` now skips a folder it cannot parse or decrypt and logs the folder UID, then returns the other folders. It no longer panics on a folder entry of the wrong type, a missing or non-text folder key, a folder key that is not a whole number of AES blocks, or a non-text `encryptedAppKey`. It also skips a folder whose parent links form a cycle, where it used to loop forever, and logs the UID where the cycle closes. The log holds no folder name, key or decrypted data, including when a key or folder data is not valid base64. `UrlSafeStrToBytes()` and `Base64ToBytes()` no longer write the text they cannot decode to the log, so a malformed token or config key does not reach the log.
* KSM-1891 - Fixed `UpdateFolder()` erasing the folder data other than the name, for example the folder color. A rename now keeps every other field and writes the data with the cipher the folder already uses. If a folder has no complete data, the call reads the folders again, and returns an error without sending an update when the data is still missing. `KeeperFolder` has a new `Data` field.
* KSM-881 - Added automatic throttle retry with exponential backoff. On HTTP 403 `{"error":"throttled"}`, PostQuery now retries up to 5 times with exponentially increasing delays (11s, 22s, 44s, 88s, 176s) plus 0–25% jitter (one-sided, so the delay always meets or exceeds the floor), honoring `retry_after` from the response when present; returns the new sentinel `ErrThrottled` (checkable via `errors.Is`) once retries are exhausted. Existing key-rotation retry behavior is unchanged.
* KSM-1276 - Fixed an invalid `ProxyUrl` being ignored, which sent the request directly instead of through the proxy. The SDK now returns an error and sends no request when `ProxyUrl` cannot be parsed or has no host. The error does not include the proxy URL, so a proxy password is not written to logs.
* KSM-1076 - Added `DbConnectionMethod` to `PamSettingsConnection`. Before this, a `pamDatabase` record's `pamSettings.connection.dbConnectionMethod` was rejected by the strict record decoder and dropped by the lenient one.
* KSM-1064 - `GetFolders()` now reads subfolders whose folder key is wrapped with AES-GCM (60 bytes) as well as AES-CBC (64 bytes), choosing the cipher by key length. `UpdateFolder()` writes the new folder name with the cipher the folder already uses. Previously a vault that held an AES-GCM subfolder could make `GetFolders()` panic.

## v1.7.0

### Upgrading

```bash
go get github.com/keeper-security/secrets-manager-go/core@v1.7.0
go mod tidy
```

Tested against Go 1.16.15, 1.20.14, 1.22.x, and 1.25.0.

**Full Changelog**: https://github.com/Keeper-Security/secrets-manager-go/compare/v1.6.2...v1.7.0

**Migration Guide**: [docs/MIGRATION_v1.7.0.md](docs/MIGRATION_v1.7.0.md)

---

### Breaking Changes

**Minimum Go version raised to 1.16** (previously 1.14) (KSM-616)

The SDK now uses `io` and `os` in place of the deprecated `ioutil` package. Required for `ioutil` removal; deprecation warnings began in Go 1.16. To upgrade:

1. Ensure your build environment uses Go 1.16 or later (`go version` must report `>= go1.16`).
2. Update CI/CD base images (`golang:1.15-*` and earlier will fail to build).
3. Ensure your `go.mod` declares `go 1.16` or higher.

**HTTP error string format change** (KSM-919)

`GetSecrets` and other API methods now return `*core.KeeperHTTPError` for all non-200 responses. The `Error()` string on the JSON-error path now includes the HTTP status code (e.g. `"POST Error: HTTPStatus=403 Error: access_denied, message=..."`) matching the format already used on the non-JSON path. Code that string-matched `"POST Error: Error: access_denied, ..."` (without the status prefix) will no longer match. Migrate to `errors.As`:

```go
var khe *core.KeeperHTTPError
if errors.As(err, &khe) {
    // khe.StatusCode, khe.ResultCode, khe.Message
}
```

**Behavioral changes: error handling on decryption failure**

The following functions previously returned non-nil empty stubs on decryption failure and now return `nil`. Callers that did not nil-check the return value will panic on dereference. Audit usage of:

- `NewRecordFromJson` (KSM-911)
- `NewFolderFromJson` / `NewKeeperFolder` (KSM-913)
- `NewKeeperFileFromJson` (KSM-914)
- `GetSecrets` now returns an error in the just-bound flow (first call after token exchange) if app key decryption fails, instead of returning an empty record list with a nil error. (KSM-916)

---

### Security

- Config files (`client-config.json`) are now written with mode 0600 (user-only read/write) to prevent unauthorized local access to KSM credentials. (KSM-701)
- Added transmission public key #18 for Gov Cloud Dev environment support. (KSM-745)

---

### Bug Fixes

**Decryption and data integrity**

- Records stored inside shared folders previously returned empty field values because the record was decrypted with the app key instead of the folder key. Folder-scoped records are now decrypted correctly. (KSM-756)
- `NewRecordFromJson` now returns `nil` on AES-GCM decryption failure instead of a stub record with empty fields. Applies at both failure points: record key decryption and record data decryption. (KSM-911)
- `NewFolderFromJson` and `NewKeeperFolder` now return `nil` on decryption failure instead of a stub folder with empty fields. (KSM-913)
- `NewKeeperFileFromJson` now returns `nil` on file key decryption failure instead of a stub file. `GetMeta` and `GetFileData` short-circuit immediately when the file key is empty. (KSM-914)
- `GetSecrets` now returns an error when app key decryption fails in the just-bound flow instead of silently returning an empty record list. (KSM-916)
- Malformed vault data (broken records, files, or folders) no longer crashes the SDK. Improved error messages are returned instead. (KSM-663)

**Serialization and API contract**

- `RecordField` JSON serialization now uses lowercase field tags (`type`, `label`, `value`, `required`) matching the vault wire format. Single-value fields passed as slices no longer produce double-nested arrays (e.g., `[["x"]]` instead of `["x"]`). (KSM-860)
- `RecordCreate.ToDict()` now always includes the `"custom"` key (empty list when no custom fields are set), which the backend requires. (KSM-826)
- Notation lookup no longer returns a duplicate UID error when a KSM app has access to both a record and a shortcut to the same record. Records are deduplicated by UID before the ambiguity check. (KSM-736)

**Network and runtime**

- `HTTPS_PROXY`/`HTTP_PROXY` environment variables are now honored when `ProxyUrl` is not explicitly set, matching standard `net/http` behavior. Previously these variables were silently ignored. (KSM-912)
- HTTP status code is now included in the caller-returned error on the JSON-error path. Previously it appeared only in the log line and the non-JSON fallback; callers on the common 4xx/5xx JSON path received no status code in `err.Error()`. (KSM-919)
- The offline-fallback cache is now consulted on network-level errors (DNS failure, connection refused, TLS failure, timeout) in addition to non-200 HTTP responses. Previously the cache was bypassed entirely when the request failed before receiving a response, providing no resilience against the most common outage mode. A warning is logged when cached records are served. (KSM-921)
- Replaced `strings.Cut()` (Go 1.18+) with `strings.SplitN()` throughout. Users on Go 1.16 or 1.17 would have seen build failures with the previous code.

---

### New Features

- KSM tokens with a region prefix are now parsed correctly: `US:`, `EU:`, `AU:`, `GOV:`, `JP:`, `CA:`. The prefix sets the server hostname automatically; no separate `Hostname` option is required. (KSM-565)
- HTTP proxy support added via `ClientOptions.ProxyUrl`. When `ProxyUrl` is not set, `HTTPS_PROXY`/`HTTP_PROXY` environment variables are honored automatically. (KSM-532)
- HTTP error responses include the HTTP status code in the error message and as a structured field. All non-200 API errors are returned as `*core.KeeperHTTPError` with `StatusCode`, `ResultCode`, and `Message` fields accessible via `errors.As`. (KSM-665, KSM-919)
- `links2Remove` parameter added to support removing file attachment links when updating records. (KSM-632)
- GraphSync link sharing support added for applications that resolve and share records via GraphSync. (KSM-626)
- `SetNotes` now uses UPSERT behavior: it creates the notes field if it does not exist on the record, in addition to updating it. Previously it silently no-op'd on records without an existing notes field. (KSM-583)

---

### Documentation and Examples

- `example/custom-cache/` updated to demonstrate offline-fallback semantics: the first call populates the cache from the live API; a second call against an unreachable API returns the cached records; after `Purge()` the original network error surfaces. Package godoc and README updated to clarify that `ICache` is an offline resilience mechanism, not a request-rate limiter. (KSM-920, builds on KSM-658)

---

### Downstream Compatibility

- Terraform Provider for Keeper Secrets Manager: compatible, no API changes affect the provider.
- Vault Plugin for Keeper Secrets Manager: compatible, no API changes affect the plugin.

package test

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/keeper-security/secrets-manager-go/core"
)

var (
	MockResponseQueue mockResponseQueue = mockResponseQueue{}
	context           *core.Context     = &core.Context{}
	Ctx               **core.Context    = &context
	mockTransport     http.RoundTripper // Preserve mock transport across resets
)

func ResetMockResponseQueue() {
	MockResponseQueue = mockResponseQueue{}
	// Preserve Transport when resetting context
	context = &core.Context{Transport: mockTransport}
	Ctx = &context
}

func TestMain(m *testing.M) {
	s := httptest.NewServer(http.HandlerFunc(Handler))
	u, err := url.Parse(s.URL)
	if err != nil {
		log.Fatalln("failed to parse httptest.Server URL:", err)
	}

	// Inject mock transport into Context for test isolation
	mockTransport = RewriteTransport{URL: u}
	context.Transport = mockTransport

	// Keep DefaultClient.Transport for backward compatibility with any direct http calls
	http.DefaultClient.Transport = mockTransport

	retCode := m.Run()

	os.Exit(retCode)
}

// MockFlags is a group of options where we can turn on/off stuff
// in the response to fake quarks from other applications
// and how they might store the data.
type MockFlags struct {
	PruneCustomFields bool // If there is no custom fields, the 'custom' key is removed from the JSON.
	PruneEmptyFields  bool
}

// MockResponse represents a response for the mock server to serve
type MockResponse struct {
	StatusCode      int
	Headers         http.Header
	Content         []byte
	Records         map[string]interface{}
	Folders         map[string]interface{}
	Reason          string
	Flags           *MockFlags
	EncryptedAppKey string // when non-empty, overrides the default "" in Dump()
}

func NewMockResponse(content []byte, statusCode int, flags *MockFlags) *MockResponse {
	// Mock a response from Secret Management Service
	mockResponse := MockResponse{
		StatusCode: statusCode,
		Headers:    http.Header{},
		Content:    content,
		Records:    map[string]interface{}{},
		Folders:    map[string]interface{}{},
		Reason:     http.StatusText(statusCode),
		Flags:      flags,
	}

	mockResponse.Headers.Add("Server", "keeper")
	mockResponse.Headers.Add("Content-Type", "application/octet-stream")
	mockResponse.Headers.Add("Connection", "keep-alive")
	mockResponse.Headers.Add("X-Frame-Options", "DENY")
	mockResponse.Headers.Add("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload")
	mockResponse.Headers.Add("X-Content-Type-Options", "nosniff")
	mockResponse.Headers.Add("X-XSS-Protection", "1; mode=block")
	mockResponse.Headers.Add("Expect-CT", "max-age=10, report-uri=\"https://keepersecurity.report-uri.com/r/d/ct/reportOnly\"")
	mockResponse.Headers.Add("Accept-Ranges", "bytes")

	return &mockResponse
}

func (m *MockResponse) Dump(secret []byte, flags *MockFlags) map[string]interface{} {
	folders := []interface{}{}
	for _, folder := range m.Folders {
		fld := folder.(*MockFolder)
		fldDump := fld.Dump(secret, flags)
		folders = append(folders, fldDump)
	}

	records := []interface{}{}
	for _, record := range m.Records {
		rec := record.(*MockRecord)
		recDump := rec.Dump(secret, flags)
		records = append(records, recDump)
	}

	response := map[string]interface{}{
		"encryptedAppKey": m.EncryptedAppKey,
		"folders":         folders,
		"records":         records,
	}

	return response
}

func (m *MockResponse) InstanceSetup(context *core.Context) {
	// Setup Response instance filled in with mock response message
	// The method requires an instance of *core.Context since that information on how to encrypt the response message.

	m.Headers.Add("Date", time.Now().UTC().Format(time.RFC1123))
	// If canned content has not been set, the create content from records/folders.
	if len(m.Content) == 0 {
		jsonStr := core.DictToJson(m.Dump(context.ClientKey, m.Flags))
		if content, err := core.EncryptAesGcm([]byte(jsonStr), context.TransmissionKey.Key); err == nil {
			m.Content = content
			m.Headers.Add("Content-Length", strconv.Itoa(len(content)))
			m.StatusCode = 200
			m.Reason = "OK"
		} else {
			log.Println("error encrypting paylod " + err.Error())
		}
	}
	// Else return the canned content. This is useful to mock errors that return plain or json text.
}

func (m *MockResponse) AddRecord(title, recordType, uid string, record *MockRecord, keeperRecord *core.Record) *MockRecord {
	if keeperRecord != nil {
		record = ConvertKeeperRecord(keeperRecord)
	} else if record == nil {
		record = NewMockRecord(recordType, uid, title)
	}
	m.Records[record.Uid] = record
	return record
}

func (m *MockResponse) AddFolder(uid string, folder *MockFolder) *MockFolder {
	if folder == nil {
		folder = NewMockFolder(uid)
	}
	m.Folders[folder.Uid] = folder
	return folder
}

// Queue up responses
// The is a FIFO queue. The queue can be loaded with mock Response instance that
// will be shift off when a request to GetResponse called.
type mockResponseQueue struct {
	queue []*MockResponse
}

func (q *mockResponseQueue) AddMockResponse(r *MockResponse) {
	if r == nil {
		log.Panicln("attempt to add nil MockResponse")
	}
	q.queue = append(q.queue, r)
}

func (q *mockResponseQueue) GetMockResponse(context *core.Context) *MockResponse {
	var rs *MockResponse = nil
	if len(q.queue) > 0 {
		rs = q.queue[0]
		q.queue = q.queue[1:]
	} else {
		log.Panicln("Not enough queued responses. Cannot get response.")
	}

	return rs
}

func Handler(w http.ResponseWriter, r *http.Request) {
	rs := MockResponseQueue.GetMockResponse(*Ctx)
	rs.InstanceSetup(*Ctx)
	for key, values := range rs.Headers {
		w.Header().Set(key, values[0])
	}
	if rs.StatusCode > 0 {
		w.WriteHeader(rs.StatusCode)
	}
	w.Write(rs.Content)
}

func NewMockHttpServer(t *testing.T) *httptest.Server {
	s := httptest.NewServer(http.HandlerFunc(Handler))
	u, err := url.Parse(s.URL)
	if err != nil {
		t.Fatal("failed to parse httptest.Server URL:", err)
	}

	// Inject mock transport into Context for test isolation
	mockTransport = RewriteTransport{URL: u}
	context.Transport = mockTransport

	// Keep DefaultClient.Transport for backward compatibility
	http.DefaultClient.Transport = mockTransport
	return s
}

func TestMockHttpServer(t *testing.T) {
	defer ResetMockResponseQueue()
	MockResponseQueue.AddMockResponse(NewMockResponse([]byte("TEST"), 200, nil))
	if resp, err := http.Get("https://127.0.0.1/test"); err != nil {
		t.Fatal("failed to send first request:", err)
	} else if body, err := io.ReadAll(resp.Body); err != nil || string(body) != "TEST" {
		t.Fatal("failed to read first request:", err)
	}
}

type RewriteTransport struct {
	Transport http.RoundTripper
	URL       *url.URL
}

func (t RewriteTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// note that url.URL.ResolveReference doesn't work here since t.u is an absolute url
	req.URL.Scheme = t.URL.Scheme
	req.URL.Host = t.URL.Host
	req.URL.Path = path.Join(t.URL.Path, req.URL.Path)
	rt := t.Transport
	if rt == nil {
		rt = http.DefaultTransport
	}
	return rt.RoundTrip(req)
}

func GetRandomUid() (uid string, err error) {
	blk := make([]byte, 16)
	_, err = rand.Read(blk)
	uid = fmt.Sprintf("%x", blk)[:22]
	return
}

type MockFolder struct {
	Uid        string
	Records    map[string]interface{}
	Key        []byte // distinct folder key, encrypted with app key when dumped
	CorruptKey bool   // when set, folderKey field is random bytes so key decryption fails
	Data       []byte // when set, the dumped entry carries this as its data field (an NSF folder entry)
}

func NewMockFolder(uid string) *MockFolder {
	if strings.TrimSpace(uid) == "" {
		uid, _ = GetRandomUid()
	}
	key, _ := core.GetRandomBytes(32)
	return &MockFolder{
		Uid:     uid,
		Records: map[string]interface{}{},
		Key:     key,
	}
}

func (f *MockFolder) AddRecord(title, recordType, uid string, record *MockRecord) *MockRecord {
	if record == nil {
		record = NewMockRecord(recordType, uid, title)
	}
	f.Records[record.Uid] = record
	return record
}

func (f *MockFolder) Dump(secret []byte, flags *MockFlags) map[string]interface{} {
	var folderKey string
	if f.CorruptKey {
		junk, _ := core.GetRandomBytes(48)
		folderKey = core.BytesToBase64(junk)
	} else {
		encFolderKey, _ := core.EncryptAesGcm(f.Key, secret)
		folderKey = core.BytesToBase64(encFolderKey)
	}

	records := []interface{}{}
	for _, record := range f.Records {
		rec := record.(*MockRecord)
		// Encrypt records with the folder key, not the app key.
		recDump := rec.Dump(f.Key, flags)
		records = append(records, recDump)
	}

	dict := map[string]interface{}{
		"folderUid": f.Uid,
		"folderKey": folderKey,
		"records":   records,
	}
	if f.Data != nil {
		dict["data"] = core.BytesToUrlSafeStr(f.Data)
	}

	return dict
}

type MockFile struct {
	Uid            string
	SecretUsed     []byte
	Name           string
	Title          string
	ContentType    string
	Url            string
	Content        []byte
	Size           int
	LastModified   int
	CorruptFileKey bool // when set, fileKey field is random bytes so key decryption fails
}

func NewMockFile(name, title, contentType, url string, content []byte, lastModified int) *MockFile {
	uid, _ := GetRandomUid()
	if title == "" {
		title = name
	}
	if contentType == "" {
		contentType = "text/plain"
	}
	if url == "" {
		url = "http://localhost/" + uid
	}
	if len(content) == 0 {
		content = []byte("ABC123")
	}
	if lastModified == 0 {
		lastModified = int(time.Now().Unix() * 1000)
	}
	return &MockFile{
		Uid:          uid,
		SecretUsed:   []byte{},
		Name:         name,
		Title:        title,
		ContentType:  contentType,
		Url:          url,
		Content:      content,
		Size:         len(content),
		LastModified: lastModified,
	}
}

func (f *MockFile) DownloadableContent() []byte {
	// The dump method will generate the content that the secret manager would return. The
	// problem is we won't know the secret here. So the dump method needs to be run before
	// this method is called. The dump method will set the last/only secret used. We need to
	// encode the content with that secret.
	if len(f.SecretUsed) == 0 {
		log.Panicln("The file has not been dumped yet, Secret is unknown.")
	}
	content, _ := core.EncryptAesGcm(f.Content, f.SecretUsed)
	return content
}

func (f *MockFile) Dump(secret []byte, flags *MockFlags) map[string]interface{} {
	f.SecretUsed = secret

	d := map[string]interface{}{
		"name":         f.Name,
		"title":        f.Title,
		"size":         f.Size,
		"lastModified": f.LastModified,
		"type":         f.ContentType,
	}

	data := core.DictToJson(d)
	encData, _ := core.EncryptAesGcm([]byte(data), secret)
	recordData := core.BytesToBase64(encData)

	var fileKey string
	if f.CorruptFileKey {
		junk, _ := core.GetRandomBytes(48)
		fileKey = core.BytesToBase64(junk)
	} else {
		encFileKey, _ := core.EncryptAesGcm(secret, secret)
		fileKey = core.BytesToBase64(encFileKey)
	}

	fileData := map[string]interface{}{
		"fileUid":      f.Uid,
		"fileKey":      fileKey,
		"data":         recordData,
		"url":          f.Url,
		"thumbnailUrl": "",
	}

	return fileData
}

type MockRecord struct {
	Uid          string
	RecordType   string
	Title        string
	Notes        string
	IsEditable   bool
	Files        map[string]interface{}
	Fields       []map[string]interface{}
	CustomFields []map[string]interface{}
	FolderUid    string // when set, added to Dump() output and FolderKey used for encryption
	FolderKey    []byte // when set, used instead of secret for record key and data encryption
	CorruptData  bool   // when set, data field is random bytes so AES-GCM decryption fails
	CorruptKey   bool   // when set, recordKey field is random bytes so key decryption fails
}

func NewMockRecord(recordType, uid, title string) *MockRecord {
	if strings.TrimSpace(uid) == "" {
		uid, _ = GetRandomUid()
	}
	if strings.TrimSpace(recordType) == "" {
		recordType = "login"
	}

	return &MockRecord{
		Uid:          uid,
		RecordType:   recordType,
		Title:        title,
		Notes:        "",
		IsEditable:   false,
		Files:        map[string]interface{}{},
		Fields:       []map[string]interface{}{},
		CustomFields: []map[string]interface{}{},
	}
}

func ConvertKeeperRecord(keeperRecord *core.Record) *MockRecord {
	mockRecord := MockRecord{
		Uid:          keeperRecord.Uid,
		RecordType:   keeperRecord.Type(),
		Title:        keeperRecord.Title(),
		Notes:        keeperRecord.Notes(),
		IsEditable:   false,
		Files:        map[string]interface{}{},
		Fields:       []map[string]interface{}{},
		CustomFields: []map[string]interface{}{},
	}

	if iFields, ok := keeperRecord.RecordDict["fields"]; ok {
		if aFields, ok := iFields.([]interface{}); ok {
			for _, fmap := range aFields {
				if fld, ok := fmap.(map[string]interface{}); ok {
					flabel, _ := fld["label"].(string)
					ftype, _ := fld["type"].(string)
					fval := []interface{}{}
					if fv, ok := fld["value"].([]interface{}); ok {
						fval = fv
					} else {
						fval = append(fval, fv)
					}
					mockRecord.Field(ftype, flabel, "", "", fval)
				}
			}
		}
	}

	if iFields, ok := keeperRecord.RecordDict["custom"]; ok {
		if aFields, ok := iFields.([]interface{}); ok {
			for _, fmap := range aFields {
				if fld, ok := fmap.(map[string]interface{}); ok {
					flabel, _ := fld["label"].(string)
					ftype, _ := fld["type"].(string)
					fval := []interface{}{}
					if fv, ok := fld["value"].([]interface{}); ok {
						fval = fv
					} else {
						fval = append(fval, fv)
					}
					mockRecord.CustomField(ftype, flabel, "", "", fval)
				}
			}
		}
	}

	// TODO - Add files
	return &mockRecord
}

func NewField(fieldType, label, required, privacyScreen string, value interface{}) map[string]interface{} {
	if _, ok := value.([]interface{}); !ok {
		value = []interface{}{value}
	}
	field := map[string]interface{}{
		"type":  fieldType,
		"value": value,
	}
	if label != "" {
		field["label"] = label
	}
	if req, err := core.StrToBool(required); err == nil {
		field["required"] = req
	}
	if ps, err := core.StrToBool(privacyScreen); err == nil {
		field["privacyScreen"] = ps
	}
	return field
}

func (r *MockRecord) Field(fieldType, label, required, privacyScreen string, value interface{}) {
	field := NewField(fieldType, label, required, privacyScreen, value)
	r.Fields = append(r.Fields, field)
}

func (r *MockRecord) CustomField(fieldType, label, required, privacyScreen string, value interface{}) {
	field := NewField(fieldType, label, required, privacyScreen, value)
	r.CustomFields = append(r.CustomFields, field)
}

func (r *MockRecord) AddFile(name, title, contentType, url string, content []byte, lastModified int) *MockFile {
	file := NewMockFile(name, title, contentType, url, content, lastModified)
	r.Files[file.Uid] = file
	return file
}

func (r *MockRecord) Dump(secret []byte, flags *MockFlags) map[string]interface{} {
	fields := []interface{}{}
	custom := []interface{}{}
	files := []interface{}{}

	if len(r.Files) > 0 {
		fileUids := []string{}
		for _, file := range r.Files {
			f := file.(*MockFile)
			fileUids = append(fileUids, f.Uid)
			files = append(files, f.Dump(secret, flags))
		}
		fields = append(fields, map[string]interface{}{
			"type":  "fileRef",
			"value": fileUids,
		})
	}

	for _, f := range r.Fields {
		fields = append(fields, f)
	}
	for _, f := range r.CustomFields {
		custom = append(custom, f)
	}

	dataMap := map[string]interface{}{
		"type":   r.RecordType,
		"title":  r.Title,
		"notes":  r.Notes,
		"fields": fields,
		"custom": custom,
	}

	if flags != nil {
		// Secrets Manager will not add a custom key if there is no custom fields. However the UI does.
		if flags.PruneCustomFields && len(custom) == 0 {
			delete(dataMap, "custom")
		}

		// Remove fields if they do not have values.
		if flags.PruneEmptyFields {
			newFields := []interface{}{}
			for i := range fields {
				if field, ok := fields[i].(map[string]interface{}); ok {
					if value, found := field["value"].([]interface{}); found && len(value) > 0 {
						newFields = append(newFields, field)
					}
				}
			}
			dataMap["fields"] = newFields
		}
	}

	jsonData := core.DictToJson(dataMap)

	// Use folder key when present (simulates record in a shared folder).
	encKey := secret
	if len(r.FolderKey) > 0 {
		encKey = r.FolderKey
	}

	var recordData string
	if r.CorruptData {
		junk, _ := core.GetRandomBytes(48)
		recordData = core.BytesToBase64(junk)
	} else {
		encData, _ := core.EncryptAesGcm([]byte(jsonData), encKey)
		recordData = core.BytesToBase64(encData)
	}

	var recordKey string
	if r.CorruptKey {
		junk, _ := core.GetRandomBytes(48)
		recordKey = core.BytesToBase64(junk)
	} else {
		recKey, _ := core.EncryptAesGcm(encKey, encKey)
		recordKey = core.BytesToBase64(recKey)
	}

	data := map[string]interface{}{
		"recordUid":  r.Uid,
		"recordKey":  recordKey,
		"data":       recordData,
		"isEditable": r.IsEditable,
		"files":      files,
	}
	if r.FolderUid != "" {
		data["folderUid"] = r.FolderUid
	}

	return data
}

// MockConfig represents a generated config for use in tests
type MockConfig struct{}

func (m MockConfig) MakeConfig(skipList []string, token, appKey, ownerKey string) map[string]string {
	config := map[string]string{}

	skipSet := make(map[string]struct{}, len(skipList))
	for _, s := range skipList {
		skipSet[s] = struct{}{}
	}

	token = strings.TrimSpace(token)
	if token == "" {
		randomBytes, _ := core.GetRandomBytes(32)
		token = core.BytesToUrlSafeStr(randomBytes)
	}

	// Generate random hostname
	rx := regexp.MustCompile("[^a-zA-Z0-9]+")
	hostname := strings.ReplaceAll("www."+rx.ReplaceAllString(core.GenerateUid(), "")+".com", "..", ".")

	smConfig := core.NewMemoryKeyValueStorage()
	core.NewSecretsManager(&core.ClientOptions{Token: token, Hostname: hostname, InsecureSkipVerify: true, Config: smConfig})

	appKey = strings.TrimSpace(appKey)
	if appKey == "" {
		randomBytes, _ := core.GetRandomBytes(32)
		appKey = core.BytesToBase64(randomBytes)
	}
	smConfig.Set(core.KEY_APP_KEY, appKey)

	ownerKey = strings.TrimSpace(ownerKey)
	if ownerKey == "" {
		ownerKey = core.GetDefaultOwnerPublicKey()
	}
	smConfig.Set(core.KEY_OWNER_PUBLIC_KEY, ownerKey)

	for _, key := range core.GetConfigKeys() {
		if _, found := skipSet[string(key)]; !found {
			if smConfig.Contains(key) {
				config[string(key)] = smConfig.Get(key)
			}
		}
	}

	return config
}

func (m MockConfig) MakeJson(config map[string]string) string {
	jsonConfig, err := json.Marshal(config)
	if err != nil {
		jsonConfig = []byte{}
	}
	return string(jsonConfig)
}

func (m MockConfig) MakeBase64(config map[string]string) string {
	return core.BytesToBase64([]byte(m.MakeJson(config)))
}

func TestFieldOrder(t *testing.T) {
	// Make sure we get the fields in the order we added them.
	// This is mainly for custom records
	// where you can have multiple text types in the standard fields.
	defer ResetMockResponseQueue()

	configJson := MockConfig{}.MakeJson(MockConfig{}.MakeConfig(nil, "", "", ""))
	config := core.NewMemoryKeyValueStorage(configJson)
	sm := core.NewSecretsManager(&core.ClientOptions{Config: config}, Ctx)

	res := NewMockResponse([]byte{}, 200, nil)
	one := res.AddRecord("", "", "", nil, nil)
	one.Field("login", "", "", "", "My Login")
	one.Field("password", "", "", "", "My Password")
	one.Field("text", "", "", "", "Random Text")
	one.CustomField("text", "My Custom 1", "", "", "MyCustom1")
	one.CustomField("secret", "My Custom 2", "", "", "MyCustom2")

	MockResponseQueue.AddMockResponse(res)

	records, err := sm.GetSecrets([]string{""})
	if err != nil || len(records) != 1 {
		t.Error("didn't get 1 record")
	}
	record := records[0]

	fields := []map[string]interface{}{}
	if flds, found := record.RecordDict["fields"]; found {
		if fs, ok := flds.([]interface{}); ok {
			for _, fd := range fs {
				if fdm, ok := fd.(map[string]interface{}); ok {
					fields = append(fields, fdm)
				}
			}
		}
	}
	if len(fields) != 3 {
		t.Error("did not find 3 standard fields")
	}
	if val, found := fields[0]["type"]; !found || fmt.Sprint(val) != "login" {
		t.Error("login is not the first standard field")
	} else if val, found := fields[1]["type"]; !found || fmt.Sprint(val) != "password" {
		t.Error("password is not the second standard field")
	} else if val, found := fields[2]["type"]; !found || fmt.Sprint(val) != "text" {
		t.Error("text is not the third standard field")
	}

	custom := []map[string]interface{}{}
	if flds, found := record.RecordDict["custom"]; found {
		if fs, ok := flds.([]interface{}); ok {
			for _, fd := range fs {
				if fdm, ok := fd.(map[string]interface{}); ok {
					custom = append(custom, fdm)
				}
			}
		}
	}
	if len(custom) != 2 {
		t.Error("did not find 2 custom fields")
	}
	if val, found := custom[0]["label"]; !found || fmt.Sprint(val) != "My Custom 1" {
		t.Error("'My Custom 1' is not the first custom field")
	} else if val, found := custom[1]["label"]; !found || fmt.Sprint(val) != "My Custom 2" {
		t.Error("'My Custom 2' is not the second custom field")
	}
}

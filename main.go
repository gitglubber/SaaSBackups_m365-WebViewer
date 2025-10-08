package main

import (
	"archive/zip"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/blevesearch/bleve/v2"
	"github.com/blevesearch/bleve/v2/search/query"
	"github.com/jhillyerd/enmime"
	"github.com/joho/godotenv"
)

var (
	key         []byte
	templates   *template.Template
	userMap     map[string]UserDisplay
	searchIndex bleve.Index
)

// --- Struct Definitions ---
type UserDisplay struct {
	ID                string
	DisplayName       string
	UserPrincipalName string
}

type MessageInfo struct {
	ID      string
	Subject string
	Date    time.Time
	From    string
	To      string
}

type MessageView struct {
	MessageInfo
	HTMLBody    template.HTML
	TextBody    string
	Attachments []*enmime.Part
	User        UserDisplay
}

type BackupError struct {
	User    string `json:"user"`
	Message string `json:"message"`
}

type BackupMetadata struct {
	CompletionTime time.Time     `json:"completionTime"`
	TotalEmails    int           `json:"totalEmails"`
	TotalSize      int64         `json:"totalSize"`
	TotalUsers     int           `json:"totalUsers"`
	Issues         []BackupError `json:"issues"`
}

type PageData struct {
	Users             []UserDisplay
	TotalStorage      string
	StatTotalUsers    int
	StatTotalMessages int64
	Metadata          *BackupMetadata
	Messages          []MessageInfo
	User              UserDisplay
	SearchQuery       string
	SortBy            string
	SortOrder         string
}

// --- Initialization ---
func init() {
	funcMap := template.FuncMap{
		"formatDate": func(t time.Time) string {
			if t.IsZero() {
				return "N/A"
			}
			return t.Format("2006-01-02 03:04 PM")
		},
	}
	templates = template.Must(template.New("").Funcs(funcMap).ParseGlob("templates/*.html"))
}

// --- Helper Functions ---
func decrypt(ciphertext []byte, key []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	if len(ciphertext) < aes.BlockSize {
		return nil, fmt.Errorf("ciphertext too short")
	}
	iv := ciphertext[:aes.BlockSize]
	ciphertext = ciphertext[aes.BlockSize:]
	stream := cipher.NewCFBDecrypter(block, iv)
	stream.XORKeyStream(ciphertext, ciphertext)
	return ciphertext, nil
}

func readEncryptedFile(filePath string, key []byte) ([]byte, error) {
	encryptedContent, err := os.ReadFile(filePath)
	if err != nil {
		return nil, err
	}
	return decrypt(encryptedContent, key)
}

func getEmailDetails(emlContent []byte) (MessageInfo, error) {
	env, err := enmime.ReadEnvelope(bytes.NewReader(emlContent))
	if err != nil {
		return MessageInfo{}, err
	}
	date, _ := env.Date()
	return MessageInfo{
		Subject: env.GetHeader("Subject"),
		Date:    date,
		From:    env.GetHeader("From"),
		To:      env.GetHeader("To"),
	}, nil
}

func loadUserMap() error {
	userMap = make(map[string]UserDisplay)
	jsonFile, err := os.Open(filepath.Join("data", "users.json"))
	if err != nil {
		return err
	}
	defer jsonFile.Close()
	byteValue, _ := io.ReadAll(jsonFile)
	var users []UserDisplay
	json.Unmarshal(byteValue, &users)
	for _, user := range users {
		userMap[user.ID] = user
	}
	return nil
}

func loadBackupMetadata() (*BackupMetadata, error) {
	metaFile, err := os.Open(filepath.Join("data", "backup_meta.json"))
	if err != nil {
		return nil, err
	}
	defer metaFile.Close()
	byteValue, _ := io.ReadAll(metaFile)
	var metadata BackupMetadata
	if err := json.Unmarshal(byteValue, &metadata); err != nil {
		return nil, err
	}
	return &metadata, nil
}

func calculateTotalStorage() string {
	var totalSize int64
	filepath.Walk(filepath.Join("downloads"), func(path string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() && strings.HasSuffix(info.Name(), ".eml") {
			totalSize += info.Size()
		}
		return nil
	})
	if totalSize < 1024 {
		return fmt.Sprintf("%d B", totalSize)
	}
	if totalSize < 1024*1024 {
		return fmt.Sprintf("%.2f KB", float64(totalSize)/1024.0)
	}
	return fmt.Sprintf("%.2f MB", float64(totalSize)/(1024.0*1024.0))
}

func calculateTotalMessages() int64 {
	var totalMessages int64
	userDirs, err := os.ReadDir("downloads")
	if err != nil {
		return 0
	}
	for _, userDir := range userDirs {
		if userDir.IsDir() {
			messageFiles, err := os.ReadDir(filepath.Join("downloads", userDir.Name()))
			if err == nil {
				totalMessages += int64(len(messageFiles))
			}
		}
	}
	return totalMessages
}

func safeFieldString(fields map[string]interface{}, key string) string {
	if val, ok := fields[key].(string); ok {
		return val
	}
	return ""
}

// --- HTTP Handlers ---

func usersHandler(w http.ResponseWriter, r *http.Request) {
	backupMeta, _ := loadBackupMetadata()
	var users []UserDisplay
	for _, user := range userMap {
		users = append(users, user)
	}
	sort.Slice(users, func(i, j int) bool { return users[i].DisplayName < users[j].DisplayName })

	data := PageData{
		Users:             users,
		TotalStorage:      calculateTotalStorage(),
		Metadata:          backupMeta,
		StatTotalMessages: calculateTotalMessages(),
	}

	if backupMeta != nil {
		data.StatTotalUsers = backupMeta.TotalUsers
	}

	templates.ExecuteTemplate(w, "dashboard.html", data)
}

func messagesHandler(w http.ResponseWriter, r *http.Request) {
	userID := r.URL.Query().Get("user")
	searchQuery := r.URL.Query().Get("q")
	sortBy := r.URL.Query().Get("sort")
	sortOrder := r.URL.Query().Get("order")

	if userID == "" {
		http.Error(w, "User ID is required.", http.StatusBadRequest)
		return
	}

	userPrefixQuery := bleve.NewPrefixQuery(userID + "/")
	userPrefixQuery.SetField("_id")

	var finalQuery query.Query
	if searchQuery != "" {
		userSearchQuery := bleve.NewQueryStringQuery(searchQuery)
		finalQuery = bleve.NewConjunctionQuery(userPrefixQuery, userSearchQuery)
	} else {
		finalQuery = userPrefixQuery
	}

	searchReq := bleve.NewSearchRequest(finalQuery)
	searchReq.Size = 200
	searchReq.Fields = []string{"*"}

	if sortBy == "" {
		sortBy = "date"
	}
	if sortOrder != "asc" && sortOrder != "desc" {
		sortOrder = "desc"
	}
	sortField := sortBy
	if sortOrder == "desc" {
		sortField = "-" + sortField
	}
	searchReq.SortBy([]string{sortField})

	searchResults, err := searchIndex.Search(searchReq)
	if err != nil {
		http.Error(w, "Search failed", http.StatusInternalServerError)
		return
	}

	var messages []MessageInfo
	for _, hit := range searchResults.Hits {
		parts := strings.Split(hit.ID, "/")
		if len(parts) != 2 {
			continue
		}
		messageID := parts[1]
		filePath := filepath.Join("downloads", userID, messageID+".eml")
		decryptedContent, err := readEncryptedFile(filePath, key)
		if err != nil {
			continue
		}
		details, _ := getEmailDetails(decryptedContent)
		details.ID = messageID
		messages = append(messages, details)
	}

	user, _ := userMap[userID]
	data := PageData{
		User:        user,
		Messages:    messages,
		SearchQuery: searchQuery,
		SortBy:      sortBy,
		SortOrder:   sortOrder,
	}
	templates.ExecuteTemplate(w, "messages.html", data)
}

func viewMessageHandler(w http.ResponseWriter, r *http.Request) {
	userID := r.URL.Query().Get("user")
	messageID := r.URL.Query().Get("message")
	filePath := filepath.Join("downloads", userID, messageID+".eml")
	decryptedContent, err := readEncryptedFile(filePath, key)
	if err != nil {
		http.Error(w, "Could not read message.", http.StatusInternalServerError)
		return
	}
	env, _ := enmime.ReadEnvelope(bytes.NewReader(decryptedContent))
	details, _ := getEmailDetails(decryptedContent)
	details.ID = messageID
	user, _ := userMap[userID]
	viewData := MessageView{
		MessageInfo: details,
		HTMLBody:    template.HTML(env.HTML),
		TextBody:    env.Text,
		Attachments: env.Attachments,
		User:        user,
	}
	templates.ExecuteTemplate(w, "view_message.html", viewData)
}

func attachmentHandler(w http.ResponseWriter, r *http.Request) {
	userID := r.URL.Query().Get("user")
	messageID := r.URL.Query().Get("message")
	attachmentFilename := r.URL.Query().Get("attachment")
	filePath := filepath.Join("downloads", userID, messageID+".eml")
	decryptedContent, err := readEncryptedFile(filePath, key)
	if err != nil {
		http.Error(w, "Could not read message.", http.StatusInternalServerError)
		return
	}
	env, err := enmime.ReadEnvelope(bytes.NewReader(decryptedContent))
	if err != nil {
		http.Error(w, "Failed to parse email.", http.StatusInternalServerError)
		return
	}
	for _, a := range env.Attachments {
		if a.FileName == attachmentFilename {
			w.Header().Set("Content-Disposition", "attachment; filename="+a.FileName)
			w.Header().Set("Content-Type", a.ContentType)
			w.Write(a.Content)
			return
		}
	}
	http.Error(w, "Attachment not found.", http.StatusNotFound)
}

func downloadMultipleHandler(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Failed to parse form", http.StatusBadRequest)
		return
	}
	userID := r.FormValue("user")
	messageIDs := r.Form["message_ids"]
	if userID == "" || len(messageIDs) == 0 {
		http.Error(w, "User ID and message selections are required.", http.StatusBadRequest)
		return
	}
	buf := new(bytes.Buffer)
	zipWriter := zip.NewWriter(buf)
	for _, msgID := range messageIDs {
		filePath := filepath.Join("downloads", userID, msgID+".eml")
		decryptedContent, err := readEncryptedFile(filePath, key)
		if err != nil {
			log.Printf("Skipping file %s: %v", msgID, err)
			continue
		}
		f, err := zipWriter.Create(msgID + ".eml")
		if err != nil {
			continue
		}
		_, err = f.Write(decryptedContent)
		if err != nil {
			continue
		}
	}
	zipWriter.Close()
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="emails.zip"`)
	w.Write(buf.Bytes())
}

// --- Main Function ---
func main() {
	if err := godotenv.Load(); err != nil {
		log.Println("Info: .env file not found.")
	}
	encryptionKey := os.Getenv("ENCRYPTION_KEY")
	key, _ = hex.DecodeString(encryptionKey)
	if err := loadUserMap(); err != nil {
		log.Println("Warning: Could not load users.json.")
	}
	indexPath := filepath.Join("data", "search.bleve")
	var err error
	searchIndex, err = bleve.Open(indexPath)
	if err != nil {
		log.Fatalf("FATAL: Could not open search index. Please run downloader. Error: %v", err)
	}

	http.HandleFunc("/", usersHandler)
	http.HandleFunc("/messages", messagesHandler)
	http.HandleFunc("/view", viewMessageHandler)
	http.HandleFunc("/attachment", attachmentHandler)
	http.HandleFunc("/download-multiple", downloadMultipleHandler)

	fmt.Println("Starting server on http://localhost:8080")
	log.Fatal(http.ListenAndServe(":8080", nil))
}

package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

type user struct {
	Email        string
	PasswordHash string
	SaltHex      string
	CreatedAt    time.Time
}

type authService struct {
	mu       sync.RWMutex
	users    map[string]user
	secret   []byte
	tokenTTL time.Duration
}

type registerRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type loginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type tokenResponse struct {
	Token string `json:"token"`
}

type meResponse struct {
	Email string `json:"email"`
}

type tokenPayload struct {
	Sub string `json:"sub"`
	Exp int64  `json:"exp"`
	Iat int64  `json:"iat"`
}

type tokenHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
}

type contextKey string

const (
	contextUserEmail contextKey = "userEmail"
	minPasswordLen               = 8
)

func main() {
	secret := os.Getenv("AUTH_SECRET")
	if secret == "" {
		secret = "dev-secret-change-me"
		log.Println("AUTH_SECRET is not set; using a default dev secret")
	}

	service := &authService{
		users:    make(map[string]user),
		secret:   []byte(secret),
		tokenTTL: 30 * time.Minute,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/register", service.handleRegister)
	mux.HandleFunc("/api/login", service.handleLogin)
	mux.Handle("/api/me", service.withAuth(http.HandlerFunc(service.handleMe)))

	server := &http.Server{
		Addr:              ":8080",
		Handler:           logRequest(mux),
		ReadHeaderTimeout: 5 * time.Second,
	}

	log.Println("Auth API listening on http://localhost:8080")
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("server error: %v", err)
	}
}

func (s *authService) handleRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	var req registerRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	req.Email = strings.TrimSpace(strings.ToLower(req.Email))

	if req.Email == "" {
		writeError(w, http.StatusBadRequest, "email is required")
		return
	}
	if len(req.Password) < minPasswordLen {
		writeError(w, http.StatusBadRequest, "password must be at least 8 characters")
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.users[req.Email]; exists {
		writeError(w, http.StatusConflict, "email already registered")
		return
	}

	salt, err := generateSalt(16)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to generate salt")
		return
	}
	hash := hashPassword(req.Password, salt)

	s.users[req.Email] = user{
		Email:        req.Email,
		PasswordHash: hash,
		SaltHex:      hex.EncodeToString(salt),
		CreatedAt:    time.Now().UTC(),
	}

	writeJSON(w, http.StatusCreated, map[string]string{"status": "registered"})
}

func (s *authService) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	var req loginRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	req.Email = strings.TrimSpace(strings.ToLower(req.Email))

	s.mu.RLock()
	current, exists := s.users[req.Email]
	s.mu.RUnlock()

	if !exists {
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}

	salt, err := hex.DecodeString(current.SaltHex)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "invalid stored credentials")
		return
	}
	if !checkPassword(req.Password, salt, current.PasswordHash) {
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}

	token, err := s.generateToken(req.Email)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate token")
		return
	}

	writeJSON(w, http.StatusOK, tokenResponse{Token: token})
}

func (s *authService) handleMe(w http.ResponseWriter, r *http.Request) {
	email, ok := r.Context().Value(contextUserEmail).(string)
	if !ok || email == "" {
		writeError(w, http.StatusUnauthorized, "missing auth context")
		return
	}

	writeJSON(w, http.StatusOK, meResponse{Email: email})
}

func (s *authService) withAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHeader := r.Header.Get("Authorization")
		if authHeader == "" {
			writeError(w, http.StatusUnauthorized, "missing Authorization header")
			return
		}
		if !strings.HasPrefix(authHeader, "Bearer ") {
			writeError(w, http.StatusUnauthorized, "invalid Authorization header")
			return
		}

		token := strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))
		email, err := s.verifyToken(token)
		if err != nil {
			writeError(w, http.StatusUnauthorized, err.Error())
			return
		}

		ctx := context.WithValue(r.Context(), contextUserEmail, email)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *authService) generateToken(email string) (string, error) {
	now := time.Now().UTC()
	header := tokenHeader{
		Alg: "HS256",
		Typ: "JWT",
	}
	payload := tokenPayload{
		Sub: email,
		Iat: now.Unix(),
		Exp: now.Add(s.tokenTTL).Unix(),
	}

	headerJSON, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	headerPart := base64.RawURLEncoding.EncodeToString(headerJSON)
	payloadPart := base64.RawURLEncoding.EncodeToString(payloadJSON)
	signingInput := headerPart + "." + payloadPart

	mac := hmac.New(sha256.New, s.secret)
	if _, err := mac.Write([]byte(signingInput)); err != nil {
		return "", err
	}
	signature := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))

	return signingInput + "." + signature, nil
}

func (s *authService) verifyToken(token string) (string, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "", errors.New("invalid token")
	}
	headerPart := parts[0]
	payloadPart := parts[1]
	signaturePart := parts[2]
	signingInput := headerPart + "." + payloadPart

	mac := hmac.New(sha256.New, s.secret)
	if _, err := mac.Write([]byte(signingInput)); err != nil {
		return "", errors.New("invalid token")
	}
	expected := mac.Sum(nil)
	sigBytes, err := base64.RawURLEncoding.DecodeString(signaturePart)
	if err != nil {
		return "", errors.New("invalid token")
	}
	if !hmac.Equal(sigBytes, expected) {
		return "", errors.New("invalid token")
	}

	rawHeader, err := base64.RawURLEncoding.DecodeString(headerPart)
	if err != nil {
		return "", errors.New("invalid token")
	}
	var header tokenHeader
	if err := json.Unmarshal(rawHeader, &header); err != nil {
		return "", errors.New("invalid token")
	}
	if header.Alg != "HS256" || header.Typ != "JWT" {
		return "", errors.New("invalid token")
	}

	rawPayload, err := base64.RawURLEncoding.DecodeString(payloadPart)
	if err != nil {
		return "", errors.New("invalid token")
	}
	var payload tokenPayload
	if err := json.Unmarshal(rawPayload, &payload); err != nil {
		return "", errors.New("invalid token")
	}
	if payload.Exp < time.Now().UTC().Unix() {
		return "", errors.New("token expired")
	}
	if payload.Sub == "" {
		return "", errors.New("invalid token")
	}
	return payload.Sub, nil
}

func generateSalt(size int) ([]byte, error) {
	salt := make([]byte, size)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	return salt, nil
}

func hashPassword(password string, salt []byte) string {
	hasher := sha256.New()
	hasher.Write(salt)
	hasher.Write([]byte(password))
	return hex.EncodeToString(hasher.Sum(nil))
}

func checkPassword(password string, salt []byte, expectedHash string) bool {
	actual := hashPassword(password, salt)
	return subtle.ConstantTimeCompare([]byte(actual), []byte(expectedHash)) == 1
}

func decodeJSON(r *http.Request, v any) error {
	if r.Body == nil {
		return errors.New("request body is required")
	}
	defer r.Body.Close()

	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(v); err != nil {
		return errors.New("invalid json body")
	}
	if decoder.More() {
		return errors.New("invalid json body")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(payload); err != nil {
		log.Printf("failed to write response: %v", err)
	}
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

func logRequest(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(w, r)
		log.Printf("%s %s %s", r.Method, r.URL.Path, time.Since(start))
	})
}

package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"embed"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	// Registration of these algorithms is still good practice for x509 parsing,
	// even though the new pkcs12 lib handles the MAC integrity check better.
	_ "crypto/sha1"
	_ "crypto/sha256"
	_ "crypto/sha512"

	"github.com/google/uuid"
	"golang.org/x/crypto/ocsp"
	
	// Clandestine's Fix: Using the maintained fork for SHA-256 P12 support
	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

//go:embed static/index.html
var staticFiles embed.FS

// Config
const (
	MaxUploadSize = 10 << 20 // 10 MB
	JobRetention  = 10 * time.Minute
)

type JobResult struct {
	ID           string    `json:"id"`
	Status       string    `json:"status"` // "processing", "good", "revoked", "unknown", "error"
	RevokedAt    string    `json:"revoked_at,omitempty"`
	SerialNumber string    `json:"serial,omitempty"`
	Message      string    `json:"message,omitempty"`
	CreatedAt    time.Time `json:"-"`
}

var (
	store   = make(map[string]JobResult)
	storeMu sync.RWMutex
)

func saveResult(id string, r JobResult) {
	storeMu.Lock()
	defer storeMu.Unlock()
	if r.CreatedAt.IsZero() {
		r.CreatedAt = time.Now()
	}
	store[id] = r
}

func getResult(id string) (JobResult, bool) {
	storeMu.RLock()
	defer storeMu.RUnlock()
	r, ok := store[id]
	return r, ok
}

func cleanupRoutine() {
	ticker := time.NewTicker(1 * time.Minute)
	for range ticker.C {
		storeMu.Lock()
		now := time.Now()
		for id, job := range store {
			if now.Sub(job.CreatedAt) > JobRetention {
				delete(store, id)
			}
		}
		storeMu.Unlock()
	}
}

func main() {
	go cleanupRoutine()

	mux := http.NewServeMux()
	mux.HandleFunc("/", indexHandler)
	mux.HandleFunc("/upload", uploadHandler)
	mux.HandleFunc("/result/", resultHandler)

	srv := &http.Server{
		Addr:         ":6969",
		Handler:      mux,
		ReadTimeout:  5 * time.Second,
		WriteTimeout: 10 * time.Second,
		IdleTimeout:  120 * time.Second,
	}

	log.Println("Starting hardened server on :6969")
	log.Fatal(srv.ListenAndServe())
}

func indexHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	f, err := staticFiles.Open("static/index.html")
	if err != nil {
		http.Error(w, "index not found", http.StatusInternalServerError)
		return
	}
	defer f.Close()

	readSeeker, ok := f.(io.ReadSeeker)
	if !ok {
		http.Error(w, "internal file error", http.StatusInternalServerError)
		return
	}
	http.ServeContent(w, r, "index.html", time.Now(), readSeeker)
}

func uploadHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, MaxUploadSize)
	if err := r.ParseMultipartForm(MaxUploadSize); err != nil {
		http.Error(w, "File too large", http.StatusBadRequest)
		return
	}

	file, fh, err := r.FormFile("p12file")
	if err != nil {
		http.Error(w, "missing p12file", http.StatusBadRequest)
		return
	}
	defer file.Close()

	password := r.FormValue("password")

	data, err := io.ReadAll(file)
	if err != nil {
		http.Error(w, "Failed to read file", http.StatusInternalServerError)
		return
	}

	log.Printf("Job received: %s (%d bytes)", fh.Filename, len(data))

	id := uuid.New().String()
	saveResult(id, JobResult{ID: id, Status: "processing", Message: "queued", CreatedAt: time.Now()})

	go func(jobID string, p12data []byte, pass string) {
		res := processP12AndOCSP(p12data, pass)
		res.ID = jobID
		res.CreatedAt = time.Now()
		saveResult(jobID, res)
	}(id, data, password)

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"id": id})
}

func resultHandler(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/result/")
	if id == "" {
		http.Error(w, "id required", http.StatusBadRequest)
		return
	}
	res, ok := getResult(id)
	if !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(res)
}

func processP12AndOCSP(p12data []byte, password string) JobResult {
	// ToPEM decodes the P12. This now uses sslmate/go-pkcs12 which supports SHA256.
	blocks, err := pkcs12.ToPEM(p12data, password)
	if err != nil {
		return JobResult{Status: "error", Message: "Incorrect password or invalid P12: " + err.Error()}
	}

	var leafCert *x509.Certificate
	var chainCerts []*x509.Certificate

	for _, b := range blocks {
		if b.Type == "CERTIFICATE" {
			cert, err := x509.ParseCertificate(b.Bytes)
			if err != nil {
				continue
			}

			// Simple heuristic: The leaf cert is the one that is *not* a CA
			// and (usually) has the OCSP server URL.
			if !cert.IsCA && len(cert.OCSPServer) > 0 {
				if leafCert == nil {
					leafCert = cert
				} else {
					// Found another non-CA cert? Add to chain for now.
					chainCerts = append(chainCerts, cert)
				}
			} else {
				chainCerts = append(chainCerts, cert)
			}
		}
	}

	// Fallback: if no clear leaf was found, assume the first cert is the leaf.
	if leafCert == nil {
		for i, c := range chainCerts {
			if !c.IsCA {
				leafCert = c
				// Remove from chain
				chainCerts = append(chainCerts[:i], chainCerts[i+1:]...)
				break
			}
		}
	}
	// If still no leaf, grab the very first cert.
	if leafCert == nil && len(chainCerts) > 0 {
		leafCert = chainCerts[0]
		chainCerts = chainCerts[1:]
	}

	if leafCert == nil {
		return JobResult{Status: "error", Message: "No certificates found in P12"}
	}

	serial := leafCert.SerialNumber.String()

	if len(leafCert.OCSPServer) == 0 {
		return JobResult{Status: "error", SerialNumber: serial, Message: "Certificate does not have an OCSP server defined"}
	}
	ocspURL := leafCert.OCSPServer[0]

	// Find Issuer
	var issuer *x509.Certificate
	for _, c := range chainCerts {
		if c.Subject.String() == leafCert.Issuer.String() {
			issuer = c
			break
		}
	}

	if issuer == nil && len(leafCert.IssuingCertificateURL) > 0 {
		for _, url := range leafCert.IssuingCertificateURL {
			ic, err := fetchCertFromURL(url)
			if err == nil && ic != nil {
				if ic.Subject.String() == leafCert.Issuer.String() {
					issuer = ic
					break
				}
			}
		}
	}

	if issuer == nil {
		return JobResult{Status: "error", SerialNumber: serial, Message: "Issuer certificate not found. Please include full chain in P12."}
	}

	// Create Request
	ocspReqBytes, err := ocsp.CreateRequest(leafCert, issuer, nil)
	if err != nil {
		return JobResult{Status: "error", SerialNumber: serial, Message: "Failed to create OCSP request: " + err.Error()}
	}

	// Send Request
	httpClient := &http.Client{Timeout: 10 * time.Second}
	httpReq, err := http.NewRequestWithContext(context.Background(), http.MethodPost, ocspURL, bytes.NewReader(ocspReqBytes))
	if err != nil {
		return JobResult{Status: "error", SerialNumber: serial, Message: "Failed to build HTTP request"}
	}

	httpReq.Header.Set("Content-Type", "application/ocsp-request")
	httpReq.Header.Set("Accept", "application/ocsp-response")
	httpReq.Header.Set("User-Agent", "Go-OCSP-Checker/1.0")

	httpResp, err := httpClient.Do(httpReq)
	if err != nil {
		return JobResult{Status: "error", SerialNumber: serial, Message: "OCSP network error: " + err.Error()}
	}
	defer httpResp.Body.Close()

	if httpResp.StatusCode != http.StatusOK {
		return JobResult{Status: "error", SerialNumber: serial, Message: fmt.Sprintf("OCSP responder error: %d", httpResp.StatusCode)}
	}

	respBytes, err := io.ReadAll(io.LimitReader(httpResp.Body, 1<<20))
	if err != nil {
		return JobResult{Status: "error", SerialNumber: serial, Message: "Failed to read OCSP response"}
	}

	parsed, err := ocsp.ParseResponseForCert(respBytes, leafCert, issuer)
	if err != nil {
		return JobResult{Status: "error", SerialNumber: serial, Message: "Invalid OCSP response signature: " + err.Error()}
	}

	switch parsed.Status {
	case ocsp.Good:
		return JobResult{Status: "good", SerialNumber: serial, Message: "Certificate is VALID"}
	case ocsp.Revoked:
		return JobResult{
			Status:       "revoked",
			SerialNumber: serial,
			RevokedAt:    parsed.RevokedAt.UTC().Format(time.RFC3339),
			Message:      fmt.Sprintf("Certificate was REVOKED at %s reason: %d", parsed.RevokedAt, parsed.RevocationReason),
		}
	case ocsp.Unknown:
		return JobResult{Status: "unknown", SerialNumber: serial, Message: "OCSP status UNKNOWN"}
	default:
		return JobResult{Status: "error", SerialNumber: serial, Message: "Unhandled OCSP status"}
	}
}

func fetchCertFromURL(url string) (*x509.Certificate, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Go-OCSP-Checker/1.0")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}

	b, err := io.ReadAll(io.LimitReader(resp.Body, 5<<20))
	if err != nil {
		return nil, err
	}

	if cert, err := x509.ParseCertificate(b); err == nil {
		return cert, nil
	}

	block, _ := pem.Decode(b)
	if block != nil {
		if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
			return cert, nil
		}
	}

	return nil, errors.New("unable to parse certificate")
}
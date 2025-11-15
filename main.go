package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"embed"
	"encoding/base64"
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
	MaxUploadSize = 300 << 20 // 300 MB (for IPAs)
	JobRetention  = 10 * time.Minute
)

// JobResult for P12 checker
type JobResult struct {
	ID           string    `json:"id"`
	Status       string    `json:"status"` // "processing", "good", "revoked", "unknown", "error"
	RevokedAt    string    `json:"revoked_at,omitempty"`
	SerialNumber string    `json:"serial,omitempty"`
	Message      string    `json:"message,omitempty"`
	CertInfo     string    `json:"cert_info,omitempty"` // <-- ADDED for "More Info"
	CreatedAt    time.Time `json:"-"`
}

// Struct for IPA cert check request
type IPACertCheckRequest struct {
	Certs []string `json:"certs"` // Array of base64-encoded cert strings
}

// Struct for individual cert OCSP result
type CertOCSPResult struct {
	Status       string `json:"status"` // "good", "revoked", "unknown", "error"
	Subject      string `json:"subject"`
	Serial       string `json:"serial"`
	Message      string `json:"message"`
	RevokedAt    string `json:"revoked_at,omitempty"`
	CertInfo     string `json:"cert_info"`
	IssuerNotFound bool   `json:"issuer_not_found,omitempty"`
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
	mux.HandleFunc("/upload-p12", p12UploadHandler)  // Renamed
	mux.HandleFunc("/check-ipa-certs", ipaCheckHandler) // NEW
	mux.HandleFunc("/result/", resultHandler)

	srv := &http.Server{
		Addr:         ":6969",
		Handler:      mux,
		ReadTimeout:  10 * time.Second, // Increased for larger uploads
		WriteTimeout: 20 * time.Second,
		IdleTimeout:  120 * time.Second,
	}

	log.Println("Starting server on :6969 with IPA support")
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

// p12UploadHandler handles the .p12 file uploads
func p12UploadHandler(w http.ResponseWriter, r *http.Request) {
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

	log.Printf("P12 Job received: %s (%d bytes)", fh.Filename, len(data))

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

// ipaCheckHandler handles OCSP checks for certs extracted from an IPA
func ipaCheckHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}

	var reqData IPACertCheckRequest
	if err := json.NewDecoder(r.Body).Decode(&reqData); err != nil {
		http.Error(w, "Invalid JSON body", http.StatusBadRequest)
		return
	}

	if len(reqData.Certs) == 0 {
		http.Error(w, "No certificates provided", http.StatusBadRequest)
		return
	}

	log.Printf("IPA Cert Check job received: %d certs", len(reqData.Certs))

	var results []CertOCSPResult
	var wg sync.WaitGroup
	resultsChan := make(chan CertOCSPResult, len(reqData.Certs))

	for _, certB64 := range reqData.Certs {
		wg.Add(1)
		go func(b64 string) {
			defer wg.Done()
			certData, err := base64.StdEncoding.DecodeString(b64)
			if err != nil {
				resultsChan <- CertOCSPResult{Status: "error", Message: "Invalid Base64"}
				return
			}
			resultsChan <- processPublicCertAndOCSP(certData)
		}(certB64)
	}

	wg.Wait()
	close(resultsChan)

	for res := range resultsChan {
		results = append(results, res)
	}

	log.Printf("IPA Cert Check job finished: %d results", len(results))
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(results)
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

// formatCertInfo formats x509.Certificate details into a readable string
func formatCertInfo(cert *x509.Certificate) string {
	var info strings.Builder
	info.WriteString(fmt.Sprintf("Subject: %s\n", cert.Subject.String()))
	info.WriteString(fmt.Sprintf("Issuer: %s\n", cert.Issuer.String()))
	info.WriteString(fmt.Sprintf("Serial: %s\n", cert.SerialNumber.String()))
	info.WriteString(fmt.Sprintf("Valid From: %s\n", cert.NotBefore.Format(time.RFC1123)))
	info.WriteString(fmt.Sprintf("Valid Until: %s\n", cert.NotAfter.Format(time.RFC1123)))
	return info.String()
}

// processPublicCertAndOCSP checks a single public cert
func processPublicCertAndOCSP(certData []byte) CertOCSPResult {
	leafCert, err := x509.ParseCertificate(certData)
	if err != nil {
		return CertOCSPResult{Status: "error", Message: "Failed to parse certificate: " + err.Error()}
	}

	serial := leafCert.SerialNumber.String()
	subject := leafCert.Subject.String()
	certInfo := formatCertInfo(leafCert)

	if len(leafCert.OCSPServer) == 0 {
		return CertOCSPResult{Status: "error", Serial: serial, Subject: subject, CertInfo: certInfo, Message: "Certificate does not have an OCSP server defined"}
	}
	ocspURL := leafCert.OCSPServer[0]

	// Find Issuer
	var issuer *x509.Certificate
	if len(leafCert.IssuingCertificateURL) > 0 {
		for _, url := range leafCert.IssuingCertificateURL {
			ic, err := fetchCertFromURL(url)
			if err == nil && ic != nil {
				// Verify the fetched cert is the correct issuer
				if err := leafCert.CheckSignatureFrom(ic); err == nil {
					issuer = ic
					log.Printf("Fetched issuer for %s from %s", subject, url)
					break
				}
			}
		}
	}

	if issuer == nil {
		return CertOCSPResult{Status: "error", Serial: serial, Subject: subject, CertInfo: certInfo, Message: "Issuer certificate could not be found or fetched. Cannot check OCSP.", IssuerNotFound: true}
	}

	// Create Request
	ocspReqBytes, err := ocsp.CreateRequest(leafCert, issuer, nil)
	if err != nil {
		return CertOCSPResult{Status: "error", Serial: serial, Subject: subject, CertInfo: certInfo, Message: "Failed to create OCSP request: " + err.Error()}
	}

	// Send Request
	ocspResp, err := sendOCSPRequest(ocspURL, ocspReqBytes, leafCert)
	if err != nil {
		return CertOCSPResult{Status: "error", Serial: serial, Subject: subject, CertInfo: certInfo, Message: err.Error()}
	}
	
	parsed, err := ocsp.ParseResponseForCert(ocspResp, leafCert, issuer)
	if err != nil {
		// This can fail if the response is "Unauthorized"
		// Try parsing without validation first
		unverifiedResp, errParse := ocsp.ParseResponse(ocspResp, nil)
		// Clandestine's Fix for build error: Cast status values to int for comparison
		if errParse == nil && unverifiedResp != nil && int(unverifiedResp.Status) == int(ocsp.Unauthorized) {
			return CertOCSPResult{Status: "error", Serial: serial, Subject: subject, CertInfo: certInfo, Message: "OCSP responder returned: Unauthorized. (This is common for new certs)"}
		}
		return CertOCSPResult{Status: "error", Serial: serial, Subject: subject, CertInfo: certInfo, Message: "Invalid OCSP response signature: " + err.Error()}
	}

	switch parsed.Status {
	case ocsp.Good:
		return CertOCSPResult{Status: "good", Serial: serial, Subject: subject, CertInfo: certInfo, Message: "Certificate is VALID"}
	case ocsp.Revoked:
		return CertOCSPResult{
			Status:    "revoked",
			Serial:    serial,
			Subject:   subject,
			CertInfo:  certInfo,
			RevokedAt: parsed.RevokedAt.UTC().Format(time.RFC3339),
			Message:   fmt.Sprintf("Certificate was REVOKED at %s reason: %d", parsed.RevokedAt, parsed.RevocationReason),
		}
	default: // ocsp.Unknown
		return CertOCSPResult{Status: "unknown", Serial: serial, Subject: subject, CertInfo: certInfo, Message: "OCSP status UNKNOWN"}
	}
}


// processP12AndOCSP checks a P12 file (which includes the private key and chain)
func processP12AndOCSP(p12data []byte, password string) JobResult {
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
			if !cert.IsCA && len(cert.OCSPServer) > 0 {
				if leafCert == nil {
					leafCert = cert
				}
			} else {
				chainCerts = append(chainCerts, cert)
			}
		}
	}
	
	// Fallback logic if first heuristic fails
	if leafCert == nil {
		for _, b := range blocks {
			if b.Type == "CERTIFICATE" {
				cert, err := x509.ParseCertificate(b.Bytes)
				if err != nil { continue }
				if !cert.IsCA {
					leafCert = cert
				} else {
					chainCerts = append(chainCerts, cert)
				}
			}
		}
	}
	// If still no leaf, grab the very first cert.
	if leafCert == nil {
		for _, b := range blocks {
			if b.Type == "CERTIFICATE" {
				cert, err := x509.ParseCertificate(b.Bytes)
				if err != nil { continue }
				leafCert = cert // Just grab the first one
				break
			}
		}
	}

	if leafCert == nil {
		return JobResult{Status: "error", Message: "No certificates found in P12"}
	}

	serial := leafCert.SerialNumber.String()
	certInfo := formatCertInfo(leafCert) // <-- Get "More Info" details

	if len(leafCert.OCSPServer) == 0 {
		return JobResult{Status: "error", SerialNumber: serial, CertInfo: certInfo, Message: "Certificate does not have an OCSP server defined"}
	}
	ocspURL := leafCert.OCSPServer[0]

	// Find Issuer
	var issuer *x509.Certificate
	for _, c := range chainCerts {
		if c.Subject.String() == leafCert.Issuer.String() {
			if err := leafCert.CheckSignatureFrom(c); err == nil {
 				issuer = c
				break
			}
		}
	}

	if issuer == nil && len(leafCert.IssuingCertificateURL) > 0 {
		for _, url := range leafCert.IssuingCertificateURL {
			ic, err := fetchCertFromURL(url)
			if err == nil && ic != nil {
				if err := leafCert.CheckSignatureFrom(ic); err == nil {
					issuer = ic
					log.Printf("Fetched issuer for %s from %s", leafCert.Subject.String(), url)
					break
				}
			}
		}
	}

	if issuer == nil {
		return JobResult{Status: "error", SerialNumber: serial, CertInfo: certInfo, Message: "Issuer certificate not found. Please include full chain in P12."}
	}

	// Create Request
	ocspReqBytes, err := ocsp.CreateRequest(leafCert, issuer, nil)
	if err != nil {
		return JobResult{Status: "error", SerialNumber: serial, CertInfo: certInfo, Message: "Failed to create OCSP request: " + err.Error()}
	}

	// Send Request
	ocspResp, err := sendOCSPRequest(ocspURL, ocspReqBytes, leafCert)
	if err != nil {
		return JobResult{Status: "error", SerialNumber: serial, CertInfo: certInfo, Message: err.Error()}
	}

	parsed, err := ocsp.ParseResponseForCert(ocspResp, leafCert, issuer)
	if err != nil {
		// Clandestine's Fix: Add "Unauthorized" check to P12 handler for consistency
		unverifiedResp, errParse := ocsp.ParseResponse(ocspResp, nil)
		if errParse == nil && unverifiedResp != nil && int(unverifiedResp.Status) == int(ocsp.Unauthorized) {
			return JobResult{Status: "error", SerialNumber: serial, CertInfo: certInfo, Message: "OCSP responder returned: Unauthorized. (This is common for new certs)"}
		}
		return JobResult{Status: "error", SerialNumber: serial, CertInfo: certInfo, Message: "Invalid OCSP response signature: " + err.Error()}
	}

	switch parsed.Status {
	case ocsp.Good:
		return JobResult{Status: "good", SerialNumber: serial, CertInfo: certInfo, Message: "Certificate is VALID"}
	case ocsp.Revoked:
		return JobResult{
			Status:       "revoked",
			SerialNumber: serial,
			CertInfo:     certInfo,
			RevokedAt:    parsed.RevokedAt.UTC().Format(time.RFC3339),
			Message:      fmt.Sprintf("Certificate was REVOKED at %s reason: %d", parsed.RevokedAt, parsed.RevocationReason),
		}
	default: // ocsp.Unknown
		return JobResult{Status: "unknown", SerialNumber: serial, CertInfo: certInfo, Message: "OCSP status UNKNOWN"}
	}
}


func sendOCSPRequest(ocspURL string, reqBytes []byte, leaf *x509.Certificate) ([]byte, error) {
	httpClient := &http.Client{Timeout: 10 * time.Second}
	httpReq, err := http.NewRequestWithContext(context.Background(), http.MethodPost, ocspURL, bytes.NewReader(reqBytes))
	if err != nil {
		return nil, fmt.Errorf("failed to build HTTP request: %w", err)
	}

	httpReq.Header.Set("Content-Type", "application/ocsp-request")
	httpReq.Header.Set("Accept", "application/ocsp-response")
	httpReq.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:132.0) Gecko/20100101 Firefox/132.0")

	httpResp, err := httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("OCSP network error: %w", err)
	}
	defer httpResp.Body.Close()

	if httpResp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("OCSP responder error: %d", httpResp.StatusCode)
	}

	respBytes, err := io.ReadAll(io.LimitReader(httpResp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("failed to read OCSP response: %w", err)
	}
	return respBytes, nil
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

	// Try DER first (common for .cer)
	if cert, err := x509.ParseCertificate(b); err == nil {
		return cert, nil
	}

	// Fallback to PEM
	block, _ := pem.Decode(b)
	if block != nil {
		if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
			return cert, nil
		}
	}

	return nil, errors.New("unable to parse certificate")
}
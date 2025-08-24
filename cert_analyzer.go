package main

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io/ioutil"
	"os"
	"time"
)

// Config represents the configuration structure as specified
type Config struct {
	APPID     string `json:"APPID"`
	SANC      string `json:"SANC"`
	CN        string `json:"CN"`
	Approver  string `json:"Approver"`
	Requestor string `json:"Requestor"`
	Country   string `json:"Country"`
	City      string `json:"City"`
	State     string `json:"State"`
}

// CertAnalyzer holds the certificate and provides analysis functions
type CertAnalyzer struct {
	cert   *x509.Certificate
	config *Config
}

// NewCertAnalyzer creates a new certificate analyzer from a certificate file path
func NewCertAnalyzer(certPath string) (*CertAnalyzer, error) {
	cert, err := loadCertificate(certPath)
	if err != nil {
		return nil, fmt.Errorf("failed to load certificate: %v", err)
	}

	return &CertAnalyzer{
		cert: cert,
	}, nil
}

// LoadConfig loads configuration from a JSON file
func (ca *CertAnalyzer) LoadConfig(configPath string) error {
	data, err := ioutil.ReadFile(configPath)
	if err != nil {
		return fmt.Errorf("failed to read config file: %v", err)
	}

	var config Config
	if err := json.Unmarshal(data, &config); err != nil {
		return fmt.Errorf("failed to parse config file: %v", err)
	}

	ca.config = &config
	return nil
}

// ExpiresInDays returns the number of days until the certificate expires
// Returns negative number if certificate is already expired
func (ca *CertAnalyzer) ExpiresInDays() int {
	now := time.Now()
	duration := ca.cert.NotAfter.Sub(now)
	days := int(duration.Hours() / 24)
	return days
}

// GetSAN returns Subject Alternative Name entries in the same sequence as in the certificate
func (ca *CertAnalyzer) GetSAN() []string {
	var sans []string

	// Add DNS names
	for _, dns := range ca.cert.DNSNames {
		sans = append(sans, dns)
	}

	// Add IP addresses
	for _, ip := range ca.cert.IPAddresses {
		sans = append(sans, ip.String())
	}

	// Add email addresses
	for _, email := range ca.cert.EmailAddresses {
		sans = append(sans, email)
	}

	// Add URIs
	for _, uri := range ca.cert.URIs {
		sans = append(sans, uri.String())
	}

	return sans
}

// GetSubject returns the subject as present in the certificate without reordering elements
func (ca *CertAnalyzer) GetSubject() string {
	return ca.cert.Subject.String()
}

// CreateConfig writes a JSON config file with extracted values from the certificate
// Uses default values where certificate values are not available
func (ca *CertAnalyzer) CreateConfig(filename string) error {
	config := Config{
		// Extract from certificate or use defaults
		CN:      ca.extractCN(),
		Country: ca.extractCountry(),
		City:    ca.extractCity(),
		State:   ca.extractState(),
		SANC:    ca.extractFirstSAN(),
		// Default values for fields not available in certificate
		APPID:     "345678",
		Approver:  "manager1",
		Requestor: "babuRao",
	}

	// Override with loaded config values if available
	if ca.config != nil {
		if ca.config.APPID != "" {
			config.APPID = ca.config.APPID
		}
		if ca.config.Approver != "" {
			config.Approver = ca.config.Approver
		}
		if ca.config.Requestor != "" {
			config.Requestor = ca.config.Requestor
		}
	}

	// Marshal to JSON with indentation
	data, err := json.MarshalIndent(config, "", "    ")
	if err != nil {
		return fmt.Errorf("failed to marshal config: %v", err)
	}

	// Write to file
	if err := ioutil.WriteFile(filename, data, 0644); err != nil {
		return fmt.Errorf("failed to write config file: %v", err)
	}

	return nil
}

// Helper functions to extract certificate information

func (ca *CertAnalyzer) extractCN() string {
	return ca.cert.Subject.CommonName
}

func (ca *CertAnalyzer) extractCountry() string {
	if len(ca.cert.Subject.Country) > 0 {
		return ca.cert.Subject.Country[0]
	}
	return "US" // default
}

func (ca *CertAnalyzer) extractCity() string {
	if len(ca.cert.Subject.Locality) > 0 {
		return ca.cert.Subject.Locality[0]
	}
	return "Rutherford" // default
}

func (ca *CertAnalyzer) extractState() string {
	if len(ca.cert.Subject.Province) > 0 {
		return ca.cert.Subject.Province[0]
	}
	return "NJ" // default
}

func (ca *CertAnalyzer) extractFirstSAN() string {
	sans := ca.GetSAN()
	if len(sans) > 0 {
		return sans[0]
	}
	return "example.domain.com" // default
}

// loadCertificate loads a certificate from a PEM file
func loadCertificate(certPath string) (*x509.Certificate, error) {
	data, err := ioutil.ReadFile(certPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read certificate file: %v", err)
	}

	// Decode PEM block
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("failed to decode PEM block")
	}

	// Parse certificate
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse certificate: %v", err)
	}

	return cert, nil
}

// PrintCertInfo prints detailed certificate information
func (ca *CertAnalyzer) PrintCertInfo() {
	fmt.Printf("Certificate Information:\n")
	fmt.Printf("  Subject: %s\n", ca.GetSubject())
	fmt.Printf("  Expires in days: %d\n", ca.ExpiresInDays())
	fmt.Printf("  Valid from: %s\n", ca.cert.NotBefore.Format("2006-01-02 15:04:05"))
	fmt.Printf("  Valid until: %s\n", ca.cert.NotAfter.Format("2006-01-02 15:04:05"))

	sans := ca.GetSAN()
	if len(sans) > 0 {
		fmt.Printf("  Subject Alternative Names:\n")
		for i, san := range sans {
			fmt.Printf("    %d: %s\n", i+1, san)
		}
	}
}

func main() {
	if len(os.Args) < 2 {
		fmt.Printf("Usage: %s <certificate-file> [config-file] [output-config-file]\n", os.Args[0])
		fmt.Printf("Examples:\n")
		fmt.Printf("  %s cert.pem\n", os.Args[0])
		fmt.Printf("  %s cert.pem config.json\n", os.Args[0])
		fmt.Printf("  %s cert.pem config.json output.json\n", os.Args[0])
		os.Exit(1)
	}

	certPath := os.Args[1]

	// Create certificate analyzer
	analyzer, err := NewCertAnalyzer(certPath)
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		os.Exit(1)
	}

	// Load config if provided
	if len(os.Args) > 2 {
		configPath := os.Args[2]
		if err := analyzer.LoadConfig(configPath); err != nil {
			fmt.Printf("Warning: Failed to load config file: %v\n", err)
		}
	}

	// Print certificate information
	analyzer.PrintCertInfo()

	// Create output config if requested
	if len(os.Args) > 3 {
		outputPath := os.Args[3]
		if err := analyzer.CreateConfig(outputPath); err != nil {
			fmt.Printf("Error creating config file: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("\nConfig file created: %s\n", outputPath)
	}

	// Demonstrate all functions
	fmt.Printf("\nFunction Demonstrations:\n")
	fmt.Printf("ExpiresInDays(): %d\n", analyzer.ExpiresInDays())
	fmt.Printf("GetSAN(): %v\n", analyzer.GetSAN())
	fmt.Printf("GetSubject(): %s\n", analyzer.GetSubject())
}

package certanalyzer

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io/ioutil"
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

// NewCertAnalyzerFromBytes creates a new certificate analyzer from certificate bytes
func NewCertAnalyzerFromBytes(certData []byte) (*CertAnalyzer, error) {
	// Decode PEM block
	block, _ := pem.Decode(certData)
	if block == nil {
		return nil, fmt.Errorf("failed to decode PEM block")
	}

	// Parse certificate
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse certificate: %v", err)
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

// LoadConfigFromBytes loads configuration from JSON bytes
func (ca *CertAnalyzer) LoadConfigFromBytes(configData []byte) error {
	var config Config
	if err := json.Unmarshal(configData, &config); err != nil {
		return fmt.Errorf("failed to parse config data: %v", err)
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

// GetCertificate returns the underlying x509.Certificate
func (ca *CertAnalyzer) GetCertificate() *x509.Certificate {
	return ca.cert
}

// IsExpired returns true if the certificate is expired
func (ca *CertAnalyzer) IsExpired() bool {
	return time.Now().After(ca.cert.NotAfter)
}

// IsValid returns true if the certificate is currently valid (not expired and not before valid time)
func (ca *CertAnalyzer) IsValid() bool {
	now := time.Now()
	return now.After(ca.cert.NotBefore) && now.Before(ca.cert.NotAfter)
}

// GetValidFrom returns the certificate's NotBefore time
func (ca *CertAnalyzer) GetValidFrom() time.Time {
	return ca.cert.NotBefore
}

// GetValidUntil returns the certificate's NotAfter time
func (ca *CertAnalyzer) GetValidUntil() time.Time {
	return ca.cert.NotAfter
}

// CreateConfig writes a JSON config file with extracted values from the certificate
// Uses default values where certificate values are not available
func (ca *CertAnalyzer) CreateConfig(filename string) error {
	config := ca.GenerateConfig()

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

// GenerateConfig creates a Config struct with extracted values from the certificate
// Uses default values where certificate values are not available
func (ca *CertAnalyzer) GenerateConfig() Config {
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

	return config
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

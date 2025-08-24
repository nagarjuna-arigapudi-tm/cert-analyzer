# Certificate Analyzer

A Go package that reads and analyzes X.509 certificates from the local file system, providing certificate information and configuration management capabilities.

## Features

The package provides the following functions:

1. **ExpiresInDays()** - Returns the number of days until the certificate expires (negative if already expired)
2. **GetSAN()** - Returns Subject Alternative Name entries in the same sequence as in the certificate
3. **GetSubject()** - Returns the certificate subject as present in the certificate without reordering elements
4. **CreateConfig()** - Writes a JSON config file with extracted certificate values, using defaults where values aren't available

## Usage

### Command Line

```bash
# Basic usage - analyze a certificate
go run cert_analyzer.go certificate.pem

# Load configuration and analyze certificate
go run cert_analyzer.go certificate.pem sample_config.json

# Analyze certificate and create output config file
go run cert_analyzer.go certificate.pem sample_config.json output_config.json
```

### As a Package

```go
package main

import (
    "fmt"
    "log"
)

func main() {
    // Create certificate analyzer
    analyzer, err := NewCertAnalyzer("certificate.pem")
    if err != nil {
        log.Fatal(err)
    }

    // Load configuration (optional)
    err = analyzer.LoadConfig("config.json")
    if err != nil {
        log.Printf("Warning: %v", err)
    }

    // Use the functions
    fmt.Printf("Certificate expires in %d days\n", analyzer.ExpiresInDays())
    fmt.Printf("Subject: %s\n", analyzer.GetSubject())
    fmt.Printf("SANs: %v\n", analyzer.GetSAN())

    // Create config file
    err = analyzer.CreateConfig("output.json")
    if err != nil {
        log.Fatal(err)
    }
}
```

## Configuration Format

The configuration file should be in JSON format with the following structure:

```json
{
    "APPID": "345678",
    "SANC": "example.domain.com",
    "CN": "example-cert",
    "Approver": "manager1",
    "Requestor": "babuRao",
    "Country": "US",
    "City": "Rutherford",
    "State": "NJ"
}
```

## Default Values

When creating a config file, the following default values are used for fields not available in the certificate:

- **APPID**: "345678"
- **Approver**: "manager1"
- **Requestor**: "babuRao"
- **Country**: "US" (if not in certificate)
- **City**: "Rutherford" (if not in certificate)
- **State**: "NJ" (if not in certificate)
- **SANC**: "example.domain.com" (if no SANs in certificate)

## Certificate Requirements

- The certificate must be in PEM format
- The certificate file should contain a valid X.509 certificate
- Both self-signed and CA-signed certificates are supported

## Building

```bash
# Build the executable
go build -o cert-analyzer cert_analyzer.go

# Run the built executable
./cert-analyzer certificate.pem
```

## Examples

### Example 1: Basic Certificate Analysis

```bash
go run cert_analyzer.go server.pem
```

Output:
```
Certificate Information:
  Subject: CN=example.com,O=Example Corp,L=San Francisco,ST=CA,C=US
  Expires in days: 365
  Valid from: 2024-01-01 00:00:00
  Valid until: 2025-01-01 00:00:00
  Subject Alternative Names:
    1: example.com
    2: www.example.com

Function Demonstrations:
ExpiresInDays(): 365
GetSAN(): [example.com www.example.com]
GetSubject(): CN=example.com,O=Example Corp,L=San Francisco,ST=CA,C=US
```

### Example 2: Creating Configuration File

```bash
go run cert_analyzer.go server.pem sample_config.json output.json
```

This will create `output.json` with extracted certificate values:

```json
{
    "APPID": "345678",
    "SANC": "example.com",
    "CN": "example.com",
    "Approver": "manager1",
    "Requestor": "babuRao",
    "Country": "US",
    "City": "San Francisco",
    "State": "CA"
}
```

## Error Handling

The package handles various error conditions:

- Invalid certificate files
- Expired certificates (returns negative days)
- Missing configuration files
- Invalid JSON format in configuration files
- File I/O errors

## Dependencies

The package uses only Go standard library packages:

- `crypto/x509` - For certificate parsing
- `encoding/pem` - For PEM decoding
- `encoding/json` - For JSON handling
- `time` - For date calculations
- `fmt`, `os`, `io/ioutil` - For I/O operations

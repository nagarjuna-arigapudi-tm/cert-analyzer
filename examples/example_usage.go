package main

import (
	"fmt"
	"log"
	"os"

	certanalyzer "cert-analyzer/lib"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Printf("Usage: %s <certificate-file>\n", os.Args[0])
		os.Exit(1)
	}

	certPath := os.Args[1]

	// Example of using the certificate analyzer as a library
	fmt.Println("=== Certificate Analyzer Library Example ===")

	// Create certificate analyzer
	analyzer, err := certanalyzer.NewCertAnalyzer(certPath)
	if err != nil {
		log.Fatalf("Error creating analyzer: %v", err)
	}

	// Demonstrate all the required functions
	fmt.Printf("\n1. ExpiresInDays(): %d days\n", analyzer.ExpiresInDays())

	fmt.Printf("\n2. GetSAN(): %v\n", analyzer.GetSAN())

	fmt.Printf("\n3. GetSubject(): %s\n", analyzer.GetSubject())

	// Generate config and display it
	config := analyzer.GenerateConfig()
	fmt.Printf("\n4. Generated Config:\n")
	fmt.Printf("   APPID: %s\n", config.APPID)
	fmt.Printf("   SANC: %s\n", config.SANC)
	fmt.Printf("   CN: %s\n", config.CN)
	fmt.Printf("   Approver: %s\n", config.Approver)
	fmt.Printf("   Requestor: %s\n", config.Requestor)
	fmt.Printf("   Country: %s\n", config.Country)
	fmt.Printf("   City: %s\n", config.City)
	fmt.Printf("   State: %s\n", config.State)

	// Additional utility functions
	fmt.Printf("\nAdditional Information:\n")
	fmt.Printf("   Is Valid: %t\n", analyzer.IsValid())
	fmt.Printf("   Is Expired: %t\n", analyzer.IsExpired())
	fmt.Printf("   Valid From: %s\n", analyzer.GetValidFrom().Format("2006-01-02 15:04:05"))
	fmt.Printf("   Valid Until: %s\n", analyzer.GetValidUntil().Format("2006-01-02 15:04:05"))

	// Create config file
	outputFile := "example_output.json"
	if err := analyzer.CreateConfig(outputFile); err != nil {
		log.Printf("Warning: Failed to create config file: %v", err)
	} else {
		fmt.Printf("\n5. CreateConfig(): Successfully created %s\n", outputFile)
	}
}

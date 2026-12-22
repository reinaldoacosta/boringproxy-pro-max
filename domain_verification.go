package boringproxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
)

const (
	domainVerificationTXTPrefix    = "boringproxy-verify="
	domainVerificationRecordPrefix = "_boringproxy."
)

type txtLookupFunc func(ctx context.Context, name string) ([]string, error)

func domainVerificationRecordName(domain string) string {
	domain = strings.ToLower(strings.TrimSpace(domain))
	domain = strings.TrimSuffix(domain, ".")
	return domainVerificationRecordPrefix + domain
}

func domainVerificationValue(token string) string {
	return domainVerificationTXTPrefix + token
}

func matchesVerificationTXT(records []string, token string) bool {
	expected := domainVerificationValue(token)
	for _, record := range records {
		if strings.EqualFold(strings.TrimSpace(record), expected) {
			return true
		}
	}
	return false
}

func domainVerificationInstructions(domain, token string) string {
	recordName := domainVerificationRecordName(domain)
	if strings.TrimSpace(domain) == "" {
		recordName = domainVerificationRecordPrefix + "<your-domain>"
	}
	return fmt.Sprintf(
		"Add a DNS TXT record to prove you control the domain:\n"+
			"  Name:  %s\n"+
			"  Value: %s\n"+
			"For example, for app.example.com use _boringproxy.app.example.com. "+
			"DNS changes may take a few minutes to propagate, then try again.",
		recordName, domainVerificationValue(token))
}

func verifyDomainOwnershipWithLookup(ctx context.Context, domain, token string, lookup txtLookupFunc) error {
	if strings.TrimSpace(token) == "" {
		return errors.New("Missing domain verification token")
	}

	recordName := domainVerificationRecordName(domain)
	records, err := lookup(ctx, recordName)
	if err == nil && matchesVerificationTXT(records, token) {
		return nil
	}

	instructions := domainVerificationInstructions(domain, token)
	if err != nil {
		return fmt.Errorf("Domain ownership verification failed for %s (%v). %s", domain, err, instructions)
	}
	return fmt.Errorf("Domain ownership verification failed for %s: required TXT record not found. %s", domain, instructions)
}

func verifyDomainOwnership(ctx context.Context, domain, token string) error {
	return verifyDomainOwnershipWithLookup(ctx, domain, token, net.DefaultResolver.LookupTXT)
}

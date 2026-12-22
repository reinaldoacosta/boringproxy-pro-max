package boringproxy

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestDomainVerificationRecordName(t *testing.T) {
	if name := domainVerificationRecordName("App.Example.COM."); name != "_boringproxy.app.example.com" {
		t.Fatalf("unexpected record name: %s", name)
	}
	if value := domainVerificationValue("tok123"); value != "boringproxy-verify=tok123" {
		t.Fatalf("unexpected record value: %s", value)
	}
}

func TestMatchesVerificationTXT(t *testing.T) {
	token := "tok123"
	if !matchesVerificationTXT([]string{"unrelated", "boringproxy-verify=tok123"}, token) {
		t.Fatal("expected matching TXT record to be accepted")
	}
	if matchesVerificationTXT([]string{"boringproxy-verify=other"}, token) {
		t.Fatal("expected wrong token TXT record to be rejected")
	}
	if matchesVerificationTXT(nil, token) {
		t.Fatal("expected empty TXT records to be rejected")
	}
}

func TestVerifyDomainOwnershipWithLookup(t *testing.T) {
	token := "tok123"
	var queriedName string

	lookupOK := func(ctx context.Context, name string) ([]string, error) {
		queriedName = name
		return []string{"v=spf1 -all", "boringproxy-verify=tok123"}, nil
	}
	if err := verifyDomainOwnershipWithLookup(context.Background(), "app.example.com", token, lookupOK); err != nil {
		t.Fatalf("expected verification to succeed: %v", err)
	}
	if queriedName != "_boringproxy.app.example.com" {
		t.Fatalf("unexpected lookup name: %s", queriedName)
	}

	lookupMissing := func(ctx context.Context, name string) ([]string, error) {
		return []string{"boringproxy-verify=wrong"}, nil
	}
	err := verifyDomainOwnershipWithLookup(context.Background(), "app.example.com", token, lookupMissing)
	if err == nil {
		t.Fatal("expected verification to fail when TXT record is missing")
	}
	if !strings.Contains(err.Error(), "_boringproxy.app.example.com") || !strings.Contains(err.Error(), "boringproxy-verify=tok123") {
		t.Fatalf("expected verification error to include record instructions, got: %v", err)
	}

	lookupErr := func(ctx context.Context, name string) ([]string, error) {
		return nil, errors.New("lookup failed")
	}
	if err := verifyDomainOwnershipWithLookup(context.Background(), "app.example.com", token, lookupErr); err == nil {
		t.Fatal("expected verification error on DNS failure")
	}
}

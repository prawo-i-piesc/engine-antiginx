package DNSReputationTest

import (
	"Engine-AntiGinx/App/SiteTests"
	"slices"
	"testing"
)

// resolvedMetadata is an established domain whose zone answered, with a configured mail policy,
// to which each test adds the one thing it is about.
func resolvedMetadata() DNSReputationMetadata {
	return DNSReputationMetadata{
		Registration: DomainRegistrationInfo{Resolved: true, AgeDays: 3650, TenureDays: 3650, LastChangedDaysAgo: 400, DaysUntilExpiry: 300, RegistrationPeriodDays: 3650},
		Resolution:   DomainResolutionInfo{Resolved: true, IPv4Addresses: []string{"203.0.113.7"}, Nameservers: []string{"ns1.example.net", "ns2.example.net"}},
		MailAuthentication: MailAuthenticationInfo{
			SPFPresent: true, DMARCPresent: true, DMARCPolicy: "reject", MailExchangersPresent: true, Unanswered: []string{},
		},
	}
}

func codes(indicators []DNSIndicator) []string {
	list := []string{}
	for _, indicator := range indicators {
		list = append(list, indicator.Code)
	}
	slices.Sort(list)
	return list
}

// A scanner without network access gets no answer from either source; that lowers the
// certainty and is not evidence against the target.
func TestNoAnswerIsNotAFinding(t *testing.T) {
	metadata := DNSReputationMetadata{
		Registration: DomainRegistrationInfo{AgeDays: -1, TenureDays: -1, LastChangedDaysAgo: -1, DaysUntilExpiry: -1, RegistrationPeriodDays: -1},
		Resolution:   DomainResolutionInfo{LookupFailed: true, LookupError: "i/o timeout"},
	}
	metadata.Indicators = evaluateDNSIndicators(metadata)

	if got := codes(metadata.Indicators); !slices.Equal(got, []string{"dns-data-unavailable", "registration-data-unavailable"}) {
		t.Errorf("indicators %v, want only the two unavailable observations", got)
	}
	if level := evaluateDNSReputationThreatLevel(metadata.Indicators); level != SiteTests.Info {
		t.Errorf("graded %v, want Info", level)
	}
	if certainty := evaluateDNSReputationCertainty(metadata); certainty != dnsReputationSparseCertainty {
		t.Errorf("certainty %d, want %d", certainty, dnsReputationSparseCertainty)
	}
}

// Several addresses of one kind are one observation, so they cannot escalate the verdict alone.
func TestAddressesOfOneKindCountOnce(t *testing.T) {
	cases := []struct {
		name     string
		networks []AddressNetworkInfo
		code     string
		level    SiteTests.ThreatLevel
	}{
		{"two loopback addresses", []AddressNetworkInfo{
			{Address: "127.0.0.1", Scope: "loopback address"},
			{Address: "::1", Scope: "loopback address"},
		}, "non-public-address", SiteTests.High},
		{"two consumer addresses", []AddressNetworkInfo{
			{Address: "198.51.100.7", Public: true, ReverseNames: []string{"dsl-198-51-100-7.isp.example"}, DynamicReverseName: true, AbusePublished: true},
			{Address: "198.51.100.8", Public: true, ReverseNames: []string{"dsl-198-51-100-8.isp.example"}, DynamicReverseName: true, AbusePublished: true},
		}, "address-in-access-network", SiteTests.Medium},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			indicators := evaluateNetworkIndicators(c.networks)
			found := 0
			for _, indicator := range indicators {
				if indicator.Code == c.code {
					found++
				}
			}
			if found != 1 {
				t.Errorf("%s reported %d times in %v, want once", c.code, found, codes(indicators))
			}
			if level := evaluateDNSReputationThreatLevel(indicators); level != c.level {
				t.Errorf("graded %v, want %v", level, c.level)
			}
		})
	}
}

// A mail record whose lookup got no answer was not observed missing.
func TestUnansweredMailLookupsAreNotMissingPolicies(t *testing.T) {
	metadata := resolvedMetadata()
	metadata.MailAuthentication = MailAuthenticationInfo{Unanswered: []string{"DMARC", "MX", "SPF"}}
	if got := codes(evaluateMailIndicators(metadata.Resolution, metadata.MailAuthentication)); len(got) != 0 {
		t.Errorf("unanswered lookups reported as %v", got)
	}

	metadata.MailAuthentication = MailAuthenticationInfo{Unanswered: []string{}}
	want := []string{"no-dmarc-policy", "no-mail-exchangers", "no-spf-policy"}
	if got := codes(evaluateMailIndicators(metadata.Resolution, metadata.MailAuthentication)); !slices.Equal(got, want) {
		t.Errorf("answered lookups reported as %v, want %v", got, want)
	}
}

package authtoken

import (
	"encoding/json/v2"
	"fmt"
	"strings"
	"testing"
)

const testSettings = `{"issuer":"https://issuer.example.test","audience":"https://api.example.test",` +
	`"allowed_principal_kinds":["interactive"]}`

func TestSettingsThatAreRefused(t *testing.T) {
	jwks, err := json.Marshal(string(readFile(t, "jwks.json")))
	if err != nil {
		t.Fatal(err)
	}
	start := func(changes string) error {
		config, err := ParseConfig([]byte(fmt.Sprintf(`{"jwks":%s,%s}`, jwks, changes)))
		if err != nil {
			return err
		}
		_, err = New(config)
		return err
	}
	good := strings.Trim(testSettings, "{}")
	if err := start(good); err != nil {
		t.Fatal(err)
	}
	for _, extra := range []string{
		`"required_tenant":"0b9d6c1e-52f4-4c0a-8a57-1d3e5f7a9b01"`,
		`"required_tenant_id":null`,
		`"required_tenant_id":""`,
		`"required_tenant_id":"0B9D6C1E-52F4-4C0A-8A57-1D3E5F7A9B01"`,
		`"required_place_id":null`,
		`"required_place_id":"main"`,
		`"clock_skew_secs":-1`,
		`"clock_skew_secs":301`,
		`"max_token_lifetime_secs":0`,
		`"max_token_lifetime_secs":3601`,
		`"jwks_hard_ttl_secs":0`,
		`"jwks_refresh_interval_secs":3601`,
		`"unknown_kid_refresh_cooldown_secs":29`,
		`"jwks_uri":"https://issuer.example.test/keys"`,
		`"tls_ca_pem":null`,
		`"tls_ca_pem":""`,
		`"tls_ca_pem":"not a certificate"`,
		`"issuer":"https://second.example.test"`,
	} {
		if start(good+","+extra) == nil {
			t.Errorf("accepted %s", extra)
		}
	}
	for _, replaced := range [][2]string{
		{`"https://issuer.example.test"`, `""`},
		{`"https://api.example.test"`, `""`},
		{`["interactive"]`, `[]`},
		{`["interactive"]`, `["person"]`},
		{`["interactive"]`, `["guest"]`},
		{`["interactive"]`, `["kiosk"]`},
		{`["interactive"]`, `["interactive","guest"]`},
		{`["interactive"]`, `["service","kiosk"]`},
		{`["interactive"]`, `null`},
	} {
		if start(strings.Replace(good, replaced[0], replaced[1], 1)) == nil {
			t.Errorf("accepted %s", replaced[1])
		}
	}
	for _, text := range []string{testSettings, `[]`, `null`, ``} {
		config, err := ParseConfig([]byte(text))
		if err == nil {
			_, err = New(config)
		}
		if err == nil {
			t.Errorf("accepted %q without keys", text)
		}
	}
}

func TestKeyAddress(t *testing.T) {
	for address, allowed := range map[string]bool{
		"https://auth.example.test/keys":      true,
		"http://127.0.0.1:8080/keys":          true,
		"http://localhost/keys":               true,
		"http://[::1]:8080/keys":              true,
		"http://auth.example.test/keys":       false,
		"http://localhost.example.test/keys":  false,
		"https://user:pass@example.test/keys": false,
		"https://auth.example.test/keys#part": false,
		"https:///keys":                       false,
		"file:///etc/keys":                    false,
		"":                                    false,
	} {
		if isAllowedAddress(address) != allowed {
			t.Errorf("%q: want %v", address, allowed)
		}
	}
}

func TestRefusalDoesNotTellTheReason(t *testing.T) {
	if text := (&Refused{"signature"}).Error(); text != "invalid token" {
		t.Fatalf("got %q", text)
	}
}

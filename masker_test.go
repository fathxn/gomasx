package gomasx

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestMaskSingleValues(t *testing.T) {
	tests := []struct {
		name string
		in   any
		kind Kind
		want any
	}{
		{"email", "john.doe@example.com", KindEmail, "j******e@e******.com"},
		{"phone", "+62 812-3456-7890", KindPhone, "+62 ***-****-7890"},
		{"credit card", "4111 1111 1111 1234", KindCreditCard, "**** **** **** 1234"},
		{"cvv", "123", KindCVV, "***"},
		{"id card", "3174090101990001", KindIDCard, "31************01"},
		{"balance", 1500000, KindBalance, "***"},
		{"bank account", "1234567890", KindBankAccount, "12****7890"},
		{"password", "secret123", KindPassword, "*********"},
		{"token", "tok_live_abcdef", KindToken, "***************"},
		{"otp", "123456", KindOTP, "******"},
		{"date of birth", "1995-07-21", KindDateOfBirth, "****-**-21"},
		{"mother maiden name", "Sri Handayani", KindMotherName, "*************"},
		{"username", "johndoe", KindUsername, "jo****e"},
		{"ip address", "192.168.10.20", KindIPAddress, "192.168.*.*"},
		{"device id", "A1B2C3D4E5", KindDeviceID, "A1******E5"},
		{"license plate", "B 1234 ABC", KindLicensePlate, "* 1*** A**"},
		{"geo location", "-6.200000,106.816666", KindGeoLocation, "***"},
		{"url", "https://example.com/reset?token=abc123&email=john.doe@example.com", KindURL, "https://example.com/reset?email=%2A%2A%2A&token=%2A%2A%2A"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Mask(tt.in, tt.kind); got != tt.want {
				t.Fatalf("Mask() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestMaskMapRecursive(t *testing.T) {
	in := map[string]any{
		"name":    "John Doe",
		"email":   "john.doe@example.com",
		"balance": 99000,
		"profile": map[string]any{
			"phone":          "081234567890",
			"address":        "Jl. Merdeka No. 10 Jakarta",
			"account_number": "1234567890",
			"access_token":   "tok_live_abcdef",
			"login_ip":       "192.168.10.20",
			"public":         "visible",
		},
	}

	got := MaskMap(in)
	want := map[string]any{
		"name":    "J*** D**",
		"email":   "j******e@e******.com",
		"balance": "***",
		"profile": map[string]any{
			"phone":          "08******7890",
			"address":        "Jl. Merdeka ********",
			"account_number": "12****7890",
			"access_token":   "***************",
			"login_ip":       "192.168.*.*",
			"public":         "visible",
		},
	}

	if !reflect.DeepEqual(got, want) {
		t.Fatalf("MaskMap() = %#v, want %#v", got, want)
	}
}

func TestMaskStructTags(t *testing.T) {
	type UserResponse struct {
		FullName string `json:"full_name"`
		Email    string `json:"email"`
		Token    string `json:"token" mask:"-"`
		Card     string `json:"card" mask:"credit_card"`
	}

	got := MaskAny(UserResponse{
		FullName: "John Doe",
		Email:    "john.doe@example.com",
		Token:    "plain-token",
		Card:     "4111111111111234",
	})

	want := map[string]any{
		"full_name": "J*** D**",
		"email":     "j******e@e******.com",
		"token":     "plain-token",
		"card":      "************1234",
	}

	if !reflect.DeepEqual(got, want) {
		t.Fatalf("MaskAny() = %#v, want %#v", got, want)
	}
}

func TestMaskJSON(t *testing.T) {
	got, err := MaskJSON([]byte(`{"email":"john.doe@example.com","idnumber":3174090101990001,"public":"visible"}`))
	if err != nil {
		t.Fatalf("MaskJSON() error = %v", err)
	}

	var decoded map[string]any
	if err := json.Unmarshal(got, &decoded); err != nil {
		t.Fatalf("json.Unmarshal() error = %v", err)
	}

	want := map[string]any{
		"email":    "j******e@e******.com",
		"idnumber": "31************01",
		"public":   "visible",
	}
	if !reflect.DeepEqual(decoded, want) {
		t.Fatalf("MaskJSON() = %#v, want %#v", decoded, want)
	}
}

func TestMaskAnyCustomMaskRune(t *testing.T) {
	got := MaskAny(
		map[string]any{"email": "john.doe@example.com"},
		Options{Mask: 'x', KeepUnknownFields: true},
	)

	want := map[string]any{"email": "jxxxxxxe@exxxxxx.com"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("MaskAny() = %#v, want %#v", got, want)
	}
}

func TestMaskCircularReference(t *testing.T) {
	type Node struct {
		Name  string
		Self  *Node
		Child map[string]any
	}

	node := &Node{
		Name: "Parent",
	}
	node.Self = node

	childMap := map[string]any{
		"parent": node,
	}
	node.Child = childMap

	got := MaskAny(node)

	m, ok := got.(map[string]any)
	if !ok {
		t.Fatalf("expected map[string]any, got %T", got)
	}

	if m["Self"] != "[Circular]" {
		t.Fatalf("expected Self to be '[Circular]', got %v", m["Self"])
	}

	child, ok := m["Child"].(map[string]any)
	if !ok {
		t.Fatalf("expected Child to be map[string]any, got %T", m["Child"])
	}

	if child["parent"] != "[Circular]" {
		t.Fatalf("expected child.parent to be '[Circular]', got %v", child["parent"])
	}
}

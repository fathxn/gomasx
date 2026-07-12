package gomasx

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"reflect"
	"strings"
	"unicode"
)

// Kind describes the sensitive data category to mask.
type Kind string

const (
	KindAuto         Kind = "auto"
	KindPhone        Kind = "phone"
	KindEmail        Kind = "email"
	KindAddress      Kind = "address"
	KindCreditCard   Kind = "credit_card"
	KindCVV          Kind = "cvv"
	KindBalance      Kind = "balance"
	KindIDCard       Kind = "id_card"
	KindBankAccount  Kind = "bank_account"
	KindPassword     Kind = "password"
	KindToken        Kind = "token"
	KindOTP          Kind = "otp"
	KindDateOfBirth  Kind = "date_of_birth"
	KindMotherName   Kind = "mother_maiden_name"
	KindUsername     Kind = "username"
	KindIPAddress    Kind = "ip_address"
	KindDeviceID     Kind = "device_id"
	KindLicensePlate Kind = "license_plate"
	KindGeoLocation  Kind = "geo_location"
	KindURL          Kind = "url"
	KindName         Kind = "name"
)

// Options configures recursive masking behavior.
type Options struct {
	// Mask is used for redacted characters.
	Mask rune
	// KeepUnknownFields keeps fields that do not match known sensitive names.
	// It defaults to true through DefaultOptions.
	KeepUnknownFields bool
}

// DefaultOptions returns conservative defaults for response-body masking.
func DefaultOptions() Options {
	return Options{
		Mask:              '*',
		KeepUnknownFields: true,
	}
}

// Mask masks a single value using the supplied sensitive-data kind.
func Mask(value any, kind Kind) any {
	return maskValue(value, kind, '*')
}

func maskValue(value any, kind Kind, mask rune) any {
	text := fmt.Sprint(value)
	if kind == KindAuto {
		kind = DetectKind("")
	}

	switch kind {
	case KindPhone:
		return maskPhone(text, mask)
	case KindEmail:
		return maskEmail(text, mask)
	case KindAddress:
		return maskAddress(text, mask)
	case KindCreditCard:
		return maskCard(text, mask)
	case KindCVV:
		return repeatMask(text, mask)
	case KindBalance:
		return maskBalance(value)
	case KindIDCard:
		return maskIdentifier(text, mask)
	case KindBankAccount:
		return maskBankAccount(text, mask)
	case KindPassword, KindToken, KindOTP, KindMotherName:
		return repeatMask(text, mask)
	case KindDateOfBirth:
		return maskDateOfBirth(text, mask)
	case KindUsername:
		return maskMiddle(text, 2, 1, mask)
	case KindIPAddress:
		return maskIPAddress(text, mask)
	case KindDeviceID:
		return maskMiddle(text, 2, 2, mask)
	case KindLicensePlate:
		return maskLicensePlate(text, mask)
	case KindGeoLocation:
		return maskGeoLocation(text, mask)
	case KindURL:
		return maskURL(text, mask)
	case KindName:
		return maskName(text, mask)
	default:
		return maskMiddle(text, 2, 2, mask)
	}
}

// MaskMap masks a response-like map recursively using field names as hints.
func MaskMap(data map[string]any) map[string]any {
	masked, _ := MaskAny(data).(map[string]any)
	return masked
}

// MaskAny recursively masks maps, slices, arrays, pointers, and structs.
//
// Struct fields can use `mask:"email"`, `mask:"phone"`, etc. Use `mask:"-"`
// to force a field to be left untouched.
func MaskAny(data any, opts ...Options) any {
	options := DefaultOptions()
	if len(opts) > 0 {
		options = opts[0]
		if options.Mask == 0 {
			options.Mask = '*'
		}
	}

	visited := make(map[uintptr]bool)
	return maskAny(reflect.ValueOf(data), "", options, visited)
}

// MaskJSON masks a JSON response body while preserving JSON as JSON.
func MaskJSON(body []byte, opts ...Options) ([]byte, error) {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()

	var data any
	if err := decoder.Decode(&data); err != nil {
		return nil, err
	}

	return json.Marshal(MaskAny(data, opts...))
}

// DetectKind returns a masking kind from a field name.
func DetectKind(fieldName string) Kind {
	name := normalizeFieldName(fieldName)
	switch {
	case hasAny(name, "email", "mail"):
		return KindEmail
	case hasAny(name, "phone", "mobile", "msisdn", "telephone", "tel", "telp", "phonenumber"):
		return KindPhone
	case hasAny(name, "address", "location"):
		return KindAddress
	case hasAny(name, "creditcard", "cardnumber", "ccnumber"):
		return KindCreditCard
	case hasAny(name, "cvv", "cvc", "securitycode"):
		return KindCVV
	case hasAny(name, "balance", "amount"):
		return KindBalance
	case hasAny(name, "bankaccount", "accountnumber", "virtualaccount", "vanumber"):
		return KindBankAccount
	case hasAny(name, "password", "passwd", "passcode", "pin", "mpin"):
		return KindPassword
	case hasAny(name, "otp", "verificationcode", "resetcode"):
		return KindOTP
	case hasAny(name, "accesstoken", "refreshtoken", "apikey", "secretkey", "sessionid", "bearer", "token"):
		return KindToken
	case hasAny(name, "dateofbirth", "birthdate", "dob"):
		return KindDateOfBirth
	case hasAny(name, "mothermaidenname", "securityanswer"):
		return KindMotherName
	case hasAny(name, "username", "userid", "userlogin"):
		return KindUsername
	case hasAny(name, "ipaddress", "loginip", "clientip", "remoteip"):
		return KindIPAddress
	case hasAny(name, "deviceid", "deviceidentifier", "imei", "serialnumber", "androidid", "idfa", "idfv", "pushtoken"):
		return KindDeviceID
	case hasAny(name, "licenseplate", "vehicleplate"):
		return KindLicensePlate
	case hasAny(name, "geolocation", "coordinate", "coordinates", "latitude", "longitude", "latlong", "geohash"):
		return KindGeoLocation
	case hasAny(name, "signedurl", "reseturl", "magiclink", "callbackurl", "downloadurl", "url"):
		return KindURL
	case hasAny(name, "identity", "identifier", "idnumber", "passport"):
		return KindIDCard
	case hasAny(name, "fullname", "name"):
		return KindName
	default:
		return ""
	}
}

func maskAny(value reflect.Value, fieldName string, opts Options, visited map[uintptr]bool) any {
	if !value.IsValid() {
		return nil
	}

	if value.Kind() == reflect.Pointer || value.Kind() == reflect.Interface {
		if value.IsNil() {
			return nil
		}
		if value.Kind() == reflect.Pointer {
			ptr := value.Pointer()
			if visited[ptr] {
				return "[Circular]"
			}
			visited[ptr] = true
			defer delete(visited, ptr)
		}
		return maskAny(value.Elem(), fieldName, opts, visited)
	}

	if kind := DetectKind(fieldName); kind != "" {
		return maskValue(value.Interface(), kind, opts.Mask)
	}

	switch value.Kind() {
	case reflect.Map:
		if value.IsNil() {
			return nil
		}
		ptr := value.Pointer()
		if visited[ptr] {
			return "[Circular]"
		}
		visited[ptr] = true
		defer delete(visited, ptr)

		if value.Type().Key().Kind() != reflect.String {
			return value.Interface()
		}
		out := make(map[string]any, value.Len())
		for _, key := range value.MapKeys() {
			name := key.String()
			out[name] = maskAny(value.MapIndex(key), name, opts, visited)
		}
		return out
	case reflect.Slice, reflect.Array:
		if value.Kind() == reflect.Slice {
			if value.IsNil() {
				return nil
			}
			ptr := value.Pointer()
			if visited[ptr] {
				return "[Circular]"
			}
			visited[ptr] = true
			defer delete(visited, ptr)
		}

		out := make([]any, value.Len())
		for i := 0; i < value.Len(); i++ {
			out[i] = maskAny(value.Index(i), fieldName, opts, visited)
		}
		return out
	case reflect.Struct:
		return maskStruct(value, opts, visited)
	default:
		if opts.KeepUnknownFields {
			return value.Interface()
		}
		return nil
	}
}

func maskStruct(value reflect.Value, opts Options, visited map[uintptr]bool) map[string]any {
	out := make(map[string]any)
	valueType := value.Type()

	for i := 0; i < value.NumField(); i++ {
		field := valueType.Field(i)
		if field.PkgPath != "" {
			continue
		}

		jsonName := jsonFieldName(field)
		if jsonName == "-" {
			continue
		}

		tag := field.Tag.Get("mask")
		if tag == "-" {
			out[jsonName] = value.Field(i).Interface()
			continue
		}
		if tag != "" {
			out[jsonName] = maskValue(value.Field(i).Interface(), Kind(tag), opts.Mask)
			continue
		}

		out[jsonName] = maskAny(value.Field(i), jsonName, opts, visited)
	}

	return out
}

func jsonFieldName(field reflect.StructField) string {
	tag := field.Tag.Get("json")
	if tag == "" {
		return field.Name
	}
	name := strings.Split(tag, ",")[0]
	if name == "" {
		return field.Name
	}
	return name
}

func maskEmail(email string, mask rune) string {
	parts := strings.Split(email, "@")
	if len(parts) != 2 {
		return maskMiddle(email, 1, 1, mask)
	}

	local := maskMiddle(parts[0], 1, 1, mask)
	domainParts := strings.Split(parts[1], ".")
	if len(domainParts) == 0 {
		return local + "@" + strings.Repeat(string(mask), 3)
	}

	domainParts[0] = maskMiddle(domainParts[0], 1, 0, mask)
	return local + "@" + strings.Join(domainParts, ".")
}

func maskPhone(phone string, mask rune) string {
	digits := countDigits(phone)
	if digits <= 4 {
		return maskDigits(phone, 0, 2, mask)
	}
	return maskDigits(phone, 2, 4, mask)
}

func maskCard(card string, mask rune) string {
	return maskDigits(card, 0, 4, mask)
}

func maskIdentifier(id string, mask rune) string {
	digits := countDigits(id)
	if digits > 0 {
		return maskDigits(id, 2, 2, mask)
	}
	return maskMiddle(id, 2, 2, mask)
}

func maskBankAccount(account string, mask rune) string {
	digits := countDigits(account)
	if digits <= 6 {
		return maskDigits(account, 0, 2, mask)
	}
	return maskDigits(account, 2, 4, mask)
}

func maskAddress(address string, mask rune) string {
	words := strings.Fields(address)
	if len(words) <= 2 {
		return maskMiddle(address, 4, 0, mask)
	}
	return strings.Join(words[:2], " ") + " " + strings.Repeat(string(mask), 8)
}

func maskName(name string, mask rune) string {
	parts := strings.Fields(name)
	for i, part := range parts {
		parts[i] = maskMiddle(part, 1, 0, mask)
	}
	return strings.Join(parts, " ")
}

func maskDateOfBirth(dob string, mask rune) string {
	if strings.TrimSpace(dob) == "" {
		return dob
	}

	var digitIndexes []int
	runes := []rune(dob)
	for i, r := range runes {
		if unicode.IsDigit(r) {
			digitIndexes = append(digitIndexes, i)
		}
	}
	if len(digitIndexes) <= 2 {
		return repeatMask(dob, mask)
	}

	out := make([]rune, len(runes))
	copy(out, runes)
	totalDigits := len(digitIndexes)
	for i, idx := range digitIndexes {
		if i < totalDigits-2 {
			out[idx] = mask
		}
	}
	return string(out)
}

func maskIPAddress(ipAddress string, mask rune) string {
	ip := net.ParseIP(strings.TrimSpace(ipAddress))
	if ip == nil {
		return maskMiddle(ipAddress, 2, 2, mask)
	}

	if ipv4 := ip.To4(); ipv4 != nil {
		parts := strings.Split(ipv4.String(), ".")
		parts[2] = string(mask)
		parts[3] = string(mask)
		return strings.Join(parts, ".")
	}

	return maskMiddle(ip.String(), 4, 4, mask)
}

func maskLicensePlate(plate string, mask rune) string {
	parts := strings.Fields(plate)
	if len(parts) == 0 {
		return plate
	}
	for i := range parts {
		parts[i] = maskMiddle(parts[i], 1, 0, mask)
	}
	return strings.Join(parts, " ")
}

func maskGeoLocation(location string, mask rune) string {
	if strings.TrimSpace(location) == "" {
		return location
	}
	return strings.Repeat(string(mask), 3)
}

func maskURL(rawURL string, mask rune) string {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Host == "" {
		return maskMiddle(rawURL, 6, 0, mask)
	}

	values := parsed.Query()
	for key := range values {
		values.Set(key, strings.Repeat(string(mask), 3))
	}
	parsed.RawQuery = values.Encode()

	if parsed.RawQuery == "" {
		parsed.Path = maskMiddle(parsed.Path, 1, 0, mask)
	}
	return parsed.String()
}

func maskBalance(value any) any {
	switch v := value.(type) {
	case int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, float32, float64:
		return "***"
	case string:
		if strings.TrimSpace(v) == "" {
			return v
		}
		return "***"
	default:
		return "***"
	}
}

func maskMiddle(text string, keepStart, keepEnd int, mask rune) string {
	runes := []rune(text)
	if len(runes) == 0 {
		return text
	}
	if len(runes) <= keepStart+keepEnd {
		return strings.Repeat(string(mask), len(runes))
	}

	masked := make([]rune, len(runes))
	copy(masked, runes)
	for i := keepStart; i < len(runes)-keepEnd; i++ {
		if !unicode.IsSpace(masked[i]) {
			masked[i] = mask
		}
	}
	return string(masked)
}

func maskDigits(text string, keepStart, keepEnd int, mask rune) string {
	total := countDigits(text)
	seen := 0
	var out strings.Builder
	for _, r := range text {
		if !unicode.IsDigit(r) {
			out.WriteRune(r)
			continue
		}
		if seen < keepStart || seen >= total-keepEnd {
			out.WriteRune(r)
		} else {
			out.WriteRune(mask)
		}
		seen++
	}
	return out.String()
}

func countDigits(text string) int {
	count := 0
	for _, r := range text {
		if unicode.IsDigit(r) {
			count++
		}
	}
	return count
}

func repeatMask(text string, mask rune) string {
	if text == "" {
		return text
	}
	return strings.Repeat(string(mask), len([]rune(text)))
}

func normalizeFieldName(name string) string {
	var b strings.Builder
	b.Grow(len(name))
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			if c >= 'A' && c <= 'Z' {
				b.WriteByte(c + 32)
			} else {
				b.WriteByte(c)
			}
		}
	}
	return b.String()
}

func hasAny(value string, needles ...string) bool {
	for _, needle := range needles {
		if strings.Contains(value, needle) {
			return true
		}
	}
	return false
}

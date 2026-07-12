# gomasx

`gomasx` is a small Go library for masking sensitive values commonly returned in API responses, such as phone numbers, email, addresses, credit card numbers, CVV, balances, bank accounts, tokens, dates of birth, device identifiers, IP addresses, URLs, and ID cards.

## Install

```sh
go get github.com/fathxn/gomasx
```

## Usage

```go
package main

import (
	"fmt"

	"github.com/fathxn/gomasx"
)

func main() {
	response := map[string]any{
		"name": "John Doe",
		"email": "john.doe@example.com",
		"phone": "081234567890",
		"balance": 1500000,
		"idnumber": "3174090101990001",
		"token": "tok_live_abcdef",
		"public": "visible",
	}

	fmt.Println(gomasx.MaskMap(response))
}
```

Mask raw JSON response bodies directly:

```go
maskedBody, err := gomasx.MaskJSON([]byte(`{"email":"john.doe@example.com", "idnumber":3174090101990001}`))
if err != nil {
	panic(err)
}

fmt.Println(string(maskedBody))
```

Struct tags can be used when field names are not enough:

```go
type UserResponse struct {
	Email string `json:"email"`
	Card  string `json:"card" mask:"credit_card"`
	Token string `json:"token" mask:"-"`
}

masked := gomasx.MaskAny(UserResponse{
	Email: "john.doe@example.com",
	Card:  "4111111111111234",
	Token: "left untouched",
})
```

## Supported Kinds

- `phone`
- `email`
- `address`
- `credit_card`
- `cvv`
- `balance`
- `id_card`
- `bank_account`
- `password`
- `token`
- `otp`
- `date_of_birth`
- `mother_maiden_name`
- `username`
- `ip_address`
- `device_id`
- `license_plate`
- `geo_location`
- `url`
- `name`

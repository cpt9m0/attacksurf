package lib

import "crypto/tls"

func Bad() *tls.Config { return &tls.Config{InsecureSkipVerify: true} }

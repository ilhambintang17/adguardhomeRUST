package main

import (
	"fmt"
	"github.com/AdguardTeam/dnscrypt"
	"go.yaml.in/yaml/v4"
)

func main() {
	rc, err := dnscrypt.GenerateResolverConfig("example.org", nil, 0)
	if err != nil {
		panic(err)
	}
	b, _ := yaml.Marshal(rc)
	fmt.Print(string(b))
}

// Command hash prints a bcrypt hash of its argument for test configurations.
package main

import (
	"fmt"
	"os"

	"golang.org/x/crypto/bcrypt"
)

func main() {
	h, err := bcrypt.GenerateFromPassword([]byte(os.Args[1]), 4)
	if err != nil {
		panic(err)
	}
	fmt.Println(string(h))
}

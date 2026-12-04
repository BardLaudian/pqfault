// Dials a TLS server and prints the outcome on one line; used by CI against pqfault personas.
package main

import (
	"crypto/tls"
	"fmt"
	"os"
)

func main() {
	c, err := tls.Dial("tcp", os.Args[1], &tls.Config{ServerName: "interop.test", InsecureSkipVerify: true})
	if err != nil {
		fmt.Println("result:", err)
		return
	}
	fmt.Println("result: ok", c.ConnectionState().CurveID)
}

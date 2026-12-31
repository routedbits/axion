// Sink receives logs and metrics in a container for tests, and prints what
// arrives: a line for each packet to port 514 and each request to port 80.
package main

import (
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
)

func main() {
	syslog, err := net.ListenPacket("udp", ":514")
	if err != nil {
		log.Fatal(err)
	}
	go func() {
		b := make([]byte, 64<<10)
		for {
			n, _, err := syslog.ReadFrom(b)
			if err != nil {
				log.Fatal(err)
			}
			fmt.Printf("syslog %q\n", b[:n])
		}
	}()
	log.Fatal(http.ListenAndServe(":80", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			log.Print(err)
			return
		}
		fmt.Printf("%s %s tenant=%s encoding=%s bytes=%d\n", r.Method, r.URL.Path, r.Header.Get("X-Scope-OrgID"), r.Header.Get("Content-Encoding"), len(b))
		w.WriteHeader(http.StatusNoContent)
	})))
}

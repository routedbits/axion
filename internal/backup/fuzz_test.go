package backup

import (
	"strings"
	"testing"
)

func FuzzServer(f *testing.F) {
	f.Add(packet(noObject+" capabilities^{}\x00report-status") + "0000")
	f.Add(packet(strings.Repeat("a", 40)+" refs/heads/main\x00report-status") + "0000")
	f.Add(packet("unpack ok") + packet("ok refs/heads/main") + "0000")
	f.Fuzz(func(t *testing.T, in string) {
		if head, err := readHead(strings.NewReader(in), "main"); err == nil && head != "" && len(head) != len(noObject) {
			t.Fatalf("head %q", head)
		}
		if err := readReport(strings.NewReader(in)); err == nil && !strings.Contains(in, "ok ") {
			t.Fatal("accepted without a word of the server")
		}
	})
}

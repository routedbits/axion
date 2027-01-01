package daemon

import (
	"log/slog"
	"reflect"
	"testing"

	"github.com/routedbits/axion/internal/collector"
	"github.com/routedbits/axion/internal/logs"
)

// TestServerHasAllParts: a part that is forgotten ends each request that needs it,
// and tests with stand-ins do not notice.
func TestServerHasAllParts(t *testing.T) {
	p := &parts{log: slog.New(slog.DiscardHandler), logs: &logs.Buffer{}, container: true}
	p.buildServer(collector.Sources{}, "", "")
	later := map[string]bool{"Engine": true, "Auth": true} // they need the server or the features
	v := reflect.ValueOf(p.server).Elem()
	for i := range v.NumField() {
		f := v.Type().Field(i)
		switch f.Type.Kind() {
		case reflect.Interface, reflect.Func, reflect.Pointer:
			if f.IsExported() && v.Field(i).IsNil() != later[f.Name] {
				t.Errorf("%s: missing is %v", f.Name, v.Field(i).IsNil())
			}
		}
	}
}

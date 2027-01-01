package traffic

import "testing"

func TestIsStaticAssetPath(t *testing.T) {
	for _, p := range []string{"/a/b.js", "/x.CSS", "/img/logo.png", "/f.woff2", "/m/map"} {
		want := p != "/m/map"
		if got := IsStaticAssetPath(p); got != want {
			t.Fatalf("IsStaticAssetPath(%q) = %v, want %v", p, got, want)
		}
	}
}

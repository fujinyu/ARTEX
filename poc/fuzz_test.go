package poc

import "testing"

// FuzzParse feeds random YAML to the template parser: templates come from an
// external corpora or user directories, so any panic means "one bad template
// takes down the whole scan process".
func FuzzParse(f *testing.F) {
	seeds := []string{
		"id: test\ninfo:\n  name: x\n  severity: high\nrules:\n  r0:\n    request:\n      method: GET\n      path: /{{a}}\n    expression: response.status == 200\n",
		"id: t\nrules:\n  r0:\n    request:\n      method: POST\n      path: /\n    expression: \"true\"\n    search: \"(?i)root\"\n",
		"rules:\n  r0:\n    expression: response.body.bcontains(b\"x\")\n",
		"id: t\ninfo:\n  name: n\nrules:\n  r0:\n    expression: |\n      response.status == 200 &&\n      response.body.bcontains(b\"a\")\n",
		"!!binary x",
		"",
		"rules: []\n",
		"rules:\n  r0: 1\n",
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := Parse(data, "fuzz.yaml")
		if err != nil {
			return
		}
		// On a successful parse, touch the fields later phases read as well, to
		// catch nil pointers left behind by lazy initialization.
		if p == nil {
			return
		}
		_ = p.ID
		_ = p.Rules
		_ = p.Expression
	})
}

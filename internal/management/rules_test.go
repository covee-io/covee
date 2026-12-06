package management

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// policyStore is a coordinator that keeps a policy, counts checks and writes,
// and refuses a policy that contains refuses.
type policyStore struct {
	policy         string
	checks, writes int
	refuses        string
}

func (f *policyStore) handle(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var in map[string]any
		_ = json.NewDecoder(r.Body).Decode(&in)
		switch r.Method + " " + r.URL.Path {
		case "GET /api/v1/policy":
			json.NewEncoder(w).Encode(map[string]string{"policy": f.policy, "updatedAt": "2026-01-02T03:04:05Z"})
		case "POST /api/v1/policy/check":
			f.checks++
			if f.refuses != "" && strings.Contains(in["policy"].(string), f.refuses) {
				w.WriteHeader(400)
				io.WriteString(w, `{"message":"tag not found"}`)
				return
			}
			io.WriteString(w, `{}`)
		case "PUT /api/v1/policy":
			f.writes++
			f.policy = in["policy"].(string)
			json.NewEncoder(w).Encode(map[string]string{"policy": f.policy})
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
		}
	}
}

type rulesView struct {
	Revision string       `json:"revision"`
	Readable bool         `json:"readable"`
	Rules    []AccessRule `json:"rules"`
	Tags     []string     `json:"tags"`
	Other    struct {
		ACLs int `json:"acls"`
		SSH  int `json:"ssh"`
	} `json:"other"`
	Error string `json:"error"`
	Code  string `json:"code"`
}

func rules(t *testing.T, w *httptest.ResponseRecorder) rulesView {
	t.Helper()
	var view rulesView
	if err := json.Unmarshal(w.Body.Bytes(), &view); err != nil {
		t.Fatalf("%v: %s", err, w.Body.String())
	}
	return view
}

const everyone = `{"src":["autogroup:member"],"dst":["autogroup:member"],"ip":["*"]}`

func TestThePolicysGrantsReadAsRules(t *testing.T) {
	f := &policyStore{policy: `{
  // Who owns which tag.
  "tagOwners": {"tag:server": [], "tag:covee-hosts": []},
  "grants": [
    {"src": ["autogroup:member"], "dst": ["tag:server"], "ip": ["tcp:22", "443"]}, // servers
    {"src": ["autogroup:member"], "dst": ["tag:covee-hosts"], "ip": ["tcp:443"]},
    {"src": ["sam@example.com"], "dst": ["10.20.0.0/16"], "ip": ["*"], "via": ["tag:server"]},
    {"src": ["autogroup:member"], "dst": ["10.9.0.0/16"], "ip": ["*"]},
  ],
  "acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}],
  "ssh": [{"action": "accept", "src": ["autogroup:member"], "dst": ["tag:server"], "users": ["autogroup:nonroot"]}],
}`}
	s := newTestServer(t, f.handle(t))
	w := request(s, "GET", "/api/access", "", bearer(), nil)
	assertStatus(t, w, 200)
	view := rules(t, w)
	if !view.Readable || len(view.Revision) != 64 || len(view.Rules) != 4 {
		t.Fatalf("view: %s", w.Body.String())
	}
	servers, hosts, via := view.Rules[0], view.Rules[1], view.Rules[2]
	if !servers.Plain || servers.KeptBy != "" || strings.Join(servers.IP, " ") != "tcp:22 443" {
		t.Fatalf("an administrator's rule: %+v", servers)
	}
	if hosts.KeptBy != "covee" {
		t.Fatalf("a rule for the network's own devices is Covee's: %+v", hosts)
	}
	if via.Plain || via.Src[0] != "sam@example.com" {
		t.Fatalf("a grant with more than src, dst and ip is not plain: %+v", via)
	}
	// The network's own tags are not offered for rules, and the other kinds of
	// rule are counted.
	if strings.Join(view.Tags, " ") != "tag:server" || view.Other.ACLs != 1 || view.Other.SSH != 1 {
		t.Fatalf("tags and other rules: %s", w.Body.String())
	}
	// What the gateway page keeps is the gateway's.
	gateway := []grant{{Src: []string{"autogroup:member"}, Dst: []string{"10.9.0.0/16"}, IP: []string{"*"}}}
	if got := keptBy(view.Rules[3], gateway); got != "gateway" {
		t.Fatalf("kept by %q", got)
	}
	if got := keptBy(view.Rules[3], nil); got != "" {
		t.Fatalf("without a gateway, kept by %q", got)
	}

	// A new network has no policy, and a policy nobody can read is said to be so.
	f.policy = ""
	if view := rules(t, request(s, "GET", "/api/access", "", bearer(), nil)); !view.Readable || len(view.Rules) != 0 || view.Rules == nil {
		t.Fatalf("an empty policy: %+v", view)
	}
	f.policy = `{"grants": [`
	if view := rules(t, request(s, "GET", "/api/access", "", bearer(), nil)); view.Readable {
		t.Fatal("a broken policy was read")
	}
}

func TestARuleIsAddedAndRemovedWithoutRewritingThePolicy(t *testing.T) {
	f := &policyStore{policy: `{
  // Servers are reached by everyone.
  "tagOwners": {"tag:server": []},
  "grants": [
    {"src": ["autogroup:member"], "dst": ["tag:server"], "ip": ["*"]}, // servers
  ],
}`}
	s := newTestServer(t, f.handle(t))
	start := rules(t, request(s, "GET", "/api/access", "", bearer(), nil))
	body := func(rule, revision string) string { return `{"rule":` + rule + `,"revision":"` + revision + `"}` }

	w := request(s, "POST", "/api/access/rules", body(everyone, start.Revision), bearer(), nil)
	assertStatus(t, w, 200)
	added := rules(t, w)
	if len(added.Rules) != 2 || added.Revision == start.Revision || f.checks != 1 || f.writes != 1 {
		t.Fatalf("after adding: %s (checks %d, writes %d)", w.Body.String(), f.checks, f.writes)
	}
	for _, want := range []string{"// Servers are reached by everyone.", "// servers", `"dst": ["autogroup:member"]`} {
		if !strings.Contains(f.policy, want) {
			t.Fatalf("the policy lost %q:\n%s", want, f.policy)
		}
	}
	// The page that still shows the old rules is told so, and nothing is written.
	assertStatus(t, request(s, "POST", "/api/access/rules", body(`{"src":["autogroup:member"],"dst":["autogroup:self"],"ip":["*"]}`, start.Revision), bearer(), nil), 409)
	// A rule that is there already is not added twice.
	assertStatus(t, request(s, "POST", "/api/access/rules", body(everyone, added.Revision), bearer(), nil), 200)
	if f.writes != 1 || strings.Count(f.policy, `"dst": ["autogroup:member"]`) != 1 {
		t.Fatalf("a present rule was written again: %d writes\n%s", f.writes, f.policy)
	}

	w = request(s, "POST", "/api/access/rules/remove", body(everyone, added.Revision), bearer(), nil)
	assertStatus(t, w, 200)
	removed := rules(t, w)
	if len(removed.Rules) != 1 || strings.Contains(f.policy, `"dst": ["autogroup:member"]`) || !strings.Contains(f.policy, "// servers") || f.writes != 2 {
		t.Fatalf("after removing: %s\n%s", w.Body.String(), f.policy)
	}
	// A rule that is gone is reported as gone.
	assertStatus(t, request(s, "POST", "/api/access/rules/remove", body(everyone, removed.Revision), bearer(), nil), 404)

	// Every change is in the activity record under its own name.
	w = request(s, "GET", "/api/audit", "", bearer(), nil)
	for _, want := range []string{"access.rule.add", "access.rule.remove", "autogroup:member → autogroup:member (*)"} {
		if !strings.Contains(w.Body.String(), want) {
			t.Fatalf("activity lacks %q: %s", want, w.Body.String())
		}
	}
}

func TestRulesThatCannotWorkAreRefusedBeforeThePolicyIsTouched(t *testing.T) {
	f := &policyStore{policy: `{"grants": [{"src": ["autogroup:member"], "dst": ["tag:covee-hosts"], "ip": ["tcp:443"]}]}`, refuses: "tag:printer"}
	s := newTestServer(t, f.handle(t))
	revision := rules(t, request(s, "GET", "/api/access", "", bearer(), nil)).Revision
	send := func(path, rule string) *httptest.ResponseRecorder {
		return request(s, "POST", path, `{"rule":`+rule+`,"revision":"`+revision+`"}`, bearer(), nil)
	}
	for rule, says := range map[string]string{
		`{"src":[],"dst":["*"],"ip":["*"]}`:                                         "who it is for",
		`{"src":["autogroup:self"],"dst":["*"],"ip":["*"]}`:                         "not who it is for",
		`{"src":["autogroup:member"],"dst":["tag:covee-console"],"ip":["*"]}`:       "Covee keeps",
		`{"src":["autogroup:member"],"dst":["the office"],"ip":["*"]}`:              "not something a rule can name",
		`{"src":["autogroup:member"],"dst":["*"],"ip":["https"]}`:                   "is not a port",
		`{"src":["autogroup:member"],"dst":["*"],"ip":["0"]}`:                       "is not a port",
		`{"src":["autogroup:member"],"dst":["*"],"ip":["9000-8000"]}`:               "is not a port",
		`{"src":["autogroup:member"],"dst":["*"],"ip":["tcp:70000"]}`:               "is not a port",
		`{"src":["sam@example.com, alex@example.com"],"dst":["*"],"ip":["tcp:22"]}`: "not something a rule can name",
	} {
		w := send("/api/access/rules", rule)
		assertStatus(t, w, 400)
		if !strings.Contains(rules(t, w).Error, says) {
			t.Fatalf("%s: %s", rule, w.Body.String())
		}
	}
	// Names a rule can use.
	for _, rule := range []string{
		`{"src":["sam@example.com","group:ops","tag:server","100.64.0.7"],"dst":["autogroup:self","autogroup:internet","10.0.0.0/8","fd7a:115c:a1e0::/48"],"ip":["tcp:22","udp:53","8000-8100","*"]}`,
	} {
		var g grant
		if err := json.Unmarshal([]byte(rule), &g); err != nil || ruleProblem(g) != "" {
			t.Fatalf("%s: %v %q", rule, err, ruleProblem(g))
		}
	}
	if f.checks != 0 || f.writes != 0 {
		t.Fatalf("a refused rule reached the coordinator: %d checks, %d writes", f.checks, f.writes)
	}
	// Covee's own rule stays.
	w := send("/api/access/rules/remove", `{"src":["autogroup:member"],"dst":["tag:covee-hosts"],"ip":["tcp:443"]}`)
	assertStatus(t, w, 400)
	// A rule the coordinator's check turns down is not saved, and the answer says what to look at.
	w = send("/api/access/rules", `{"src":["autogroup:member"],"dst":["tag:printer"],"ip":["tcp:631"]}`)
	assertStatus(t, w, 400)
	if view := rules(t, w); view.Code != "rule_refused" || !strings.Contains(view.Error, "every person, tag and address") || f.checks != 1 || f.writes != 0 {
		t.Fatalf("a refused rule: %s (checks %d, writes %d)", w.Body.String(), f.checks, f.writes)
	}
	// A policy that can't be read as rules is corrected as text, not through rules.
	f.policy = `{"grants": {}}`
	revision = rules(t, request(s, "GET", "/api/access", "", bearer(), nil)).Revision
	assertStatus(t, send("/api/access/rules", everyone), 409)
}

func TestTheNetworkIsDescribedForTheSettingsPage(t *testing.T) {
	s := newTestServer(t, func(w http.ResponseWriter, r *http.Request) { t.Errorf("unexpected %s %s", r.Method, r.URL.Path) })
	s.config.ControlURL = "https://control.example.test"
	s.config.AdditionalOrigins = []string{"https://console.mesh.example.test"}
	w := request(s, "GET", "/api/network", "", bearer(), nil)
	assertStatus(t, w, 200)
	var out struct {
		ControlURL  string   `json:"controlURL"`
		ConsoleURLs []string `json:"consoleURLs"`
		SignIn      string   `json:"signIn"`
		Gateway     bool     `json:"gateway"`
		Hosts       bool     `json:"hosts"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.ControlURL != "https://control.example.test" || strings.Join(out.ConsoleURLs, " ") != "http://127.0.0.1:8088 https://console.mesh.example.test" || out.SignIn != "token" || out.Gateway || out.Hosts {
		t.Fatalf("network: %s", w.Body.String())
	}
	if strings.Contains(w.Body.String(), testToken) || strings.Contains(w.Body.String(), testAPIKey) {
		t.Fatal("the description carries a secret")
	}
}

func TestARuleTheGatewayKeepsIsChangedOnTheGatewayPage(t *testing.T) {
	f := &fakeGatewayHeadscale{policy: `{"grants": [{"src": ["autogroup:member"], "dst": ["tag:printer"], "ip": ["tcp:631"]}]}`}
	s, _ := newGatewayServer(t, f)
	revision, _ := gatewayState(t, s)
	assertStatus(t, request(s, "PUT", "/api/gateway", `{"revision":"`+revision+`","entries":[{"label":"Office","destinations":["10.60.0.0/16"],"users":[]}],"dns":[]}`, bearer(), nil), 200)

	view := rules(t, request(s, "GET", "/api/access", "", bearer(), nil))
	if len(view.Rules) != 2 || view.Rules[0].KeptBy != "" || view.Rules[1].KeptBy != "gateway" || view.Rules[1].Dst[0] != "10.60.0.0/16" {
		t.Fatalf("rules: %+v", view.Rules)
	}
	f.mu.Lock()
	writes := f.writes
	f.mu.Unlock()
	remove := func(rule string) *httptest.ResponseRecorder {
		return request(s, "POST", "/api/access/rules/remove", `{"rule":`+rule+`,"revision":"`+view.Revision+`"}`, bearer(), nil)
	}
	w := remove(`{"src":["autogroup:member"],"dst":["10.60.0.0/16"],"ip":["*"]}`)
	assertStatus(t, w, 400)
	if out := rules(t, w); out.Code != "rule_kept" || !strings.Contains(out.Error, "Gateway page") {
		t.Fatalf("refusal: %s", w.Body.String())
	}
	f.mu.Lock()
	if f.writes != writes {
		t.Fatal("the gateway's rule was written over")
	}
	f.mu.Unlock()
	// The administrator's own rule next to it is theirs to remove.
	w = remove(`{"src":["autogroup:member"],"dst":["tag:printer"],"ip":["tcp:631"]}`)
	assertStatus(t, w, 200)
	if out := rules(t, w); len(out.Rules) != 1 || out.Rules[0].KeptBy != "gateway" {
		t.Fatalf("after removing: %s", w.Body.String())
	}
}

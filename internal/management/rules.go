package management

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/tailscale/hujson"
)

// The Access page. It shows the policy's grants as rules and adds or removes
// one at a time, so an administrator decides who reaches what without writing
// the policy by hand. The policy text stays the only store. Every change
// edits it in place, so comments survive, is checked by Headscale before it
// is saved, and is refused when the policy changed since the page loaded it.

// AccessRule is one grant of the policy as the Access page shows it.
type AccessRule struct {
	Src []string `json:"src"`
	Dst []string `json:"dst"`
	IP  []string `json:"ip"`
	// KeptBy names who maintains the rule: "" for the administrator, "covee"
	// for the network's own devices, "gateway" for the Gateway page. A kept
	// rule is put back by its keeper, so the page does not offer to remove it.
	KeptBy string `json:"keptBy"`
	// Plain is false for a grant with more than src, dst and ip. The page
	// shows it, and it changes only as policy text.
	Plain bool `json:"plain"`
}

func (rule AccessRule) grant() grant { return grant{Src: rule.Src, Dst: rule.Dst, IP: rule.IP} }

// access is what the Access page needs of a policy.
type access struct {
	rules []AccessRule
	// tags are the tags devices can carry, without the network's own.
	tags []string
	// Rules in the policy's other sections, which the page only counts.
	acls, ssh int
}

// readAccess reads the rules and tags of a policy.
func readAccess(policy string) (access, error) {
	out := access{rules: []AccessRule{}, tags: []string{}}
	if strings.TrimSpace(policy) == "" {
		return out, nil
	}
	doc, err := hujson.Parse([]byte(policy))
	if err != nil {
		return out, errors.New("the policy text is not valid")
	}
	doc.Standardize()
	var view struct {
		TagOwners map[string]json.RawMessage `json:"tagOwners"`
		Grants    []json.RawMessage          `json:"grants"`
		ACLs      []json.RawMessage          `json:"acls"`
		SSH       []json.RawMessage          `json:"ssh"`
	}
	if err := json.Unmarshal(doc.Pack(), &view); err != nil {
		return out, errors.New("the policy text has a section in an unexpected form")
	}
	for _, raw := range view.Grants {
		out.rules = append(out.rules, ruleOf(raw))
	}
	for tag := range view.TagOwners {
		if !strings.HasPrefix(tag, coveeTagPrefix) {
			out.tags = append(out.tags, tag)
		}
	}
	sort.Strings(out.tags)
	out.acls, out.ssh = len(view.ACLs), len(view.SSH)
	return out, nil
}

// ruleOf reads one grant. It is plain when it has src, dst and ip as lists of
// names and nothing else.
func ruleOf(raw json.RawMessage) AccessRule {
	rule := AccessRule{Src: []string{}, Dst: []string{}, IP: []string{}}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return rule
	}
	rule.Plain = len(fields) == 3
	for name, into := range map[string]*[]string{"src": &rule.Src, "dst": &rule.Dst, "ip": &rule.IP} {
		var list []string
		if value, ok := fields[name]; !ok || json.Unmarshal(value, &list) != nil || list == nil {
			rule.Plain = false
			continue
		}
		*into = list
	}
	return rule
}

// keptBy names who maintains a rule, given the rules the gateway keeps.
func keptBy(rule AccessRule, gateway []grant) string {
	for _, name := range append(slices.Clone(rule.Src), rule.Dst...) {
		if strings.HasPrefix(name, coveeTagPrefix) {
			return "covee"
		}
	}
	if rule.Plain && slices.ContainsFunc(gateway, func(g grant) bool { return sameGrant(g, rule.grant()) }) {
		return "gateway"
	}
	return ""
}

// gatewayGrants are the rules the Gateway page keeps in the policy.
func (s *Server) gatewayGrants() []grant {
	if s.gateway == nil {
		return nil
	}
	s.gateway.mu.Lock()
	defer s.gateway.mu.Unlock()
	return s.gateway.plan().grants
}

func (s *Server) accessView(policy wire) map[string]any {
	text := policy.str("policy")
	view := map[string]any{"revision": revision(text), "updatedAt": policy.str("updatedAt", "updated_at"), "readable": true, "rules": []AccessRule{}, "tags": []string{}, "other": map[string]int{"acls": 0, "ssh": 0}}
	found, err := readAccess(text)
	if err != nil {
		view["readable"] = false
		return view
	}
	gateway := s.gatewayGrants()
	for i := range found.rules {
		found.rules[i].KeptBy = keptBy(found.rules[i], gateway)
	}
	view["rules"], view["tags"] = found.rules, found.tags
	view["other"] = map[string]int{"acls": found.acls, "ssh": found.ssh}
	return view
}

func (s *Server) getAccess(w http.ResponseWriter, r *http.Request) {
	out, err := s.upstream.policy(r.Context())
	if err != nil {
		upstreamFail(w, err)
		return
	}
	respond(w, 200, s.accessView(out))
}

// changeRule adds one rule to the policy, or removes one from it.
func (s *Server) changeRule(w http.ResponseWriter, r *http.Request, add bool) {
	var in struct {
		Rule     grant  `json:"rule"`
		Revision string `json:"revision"`
	}
	if !decode(w, r, &in) {
		return
	}
	if len(in.Revision) != 64 {
		fail(w, 400, "invalid_input", "The rule and the revision the rules were loaded at are required")
		return
	}
	if problem := ruleProblem(in.Rule); problem != "" {
		fail(w, 400, "invalid_input", problem)
		return
	}
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	current, err := s.upstream.policy(r.Context())
	if err != nil {
		upstreamFail(w, err)
		return
	}
	text := current.str("policy")
	if !sameSecret(in.Revision, revision(text)) {
		fail(w, 409, "revision_conflict", "The rules changed since this page loaded them. Refresh and try again.")
		return
	}
	found, err := readAccess(text)
	if err != nil {
		fail(w, 409, "policy_unreadable", "The policy text can't be read as rules. Correct it under Policy text first.")
		return
	}
	wanted := AccessRule{Src: in.Rule.Src, Dst: in.Rule.Dst, IP: in.Rule.IP, Plain: true}
	present := slices.ContainsFunc(found.rules, func(have AccessRule) bool { return have.Plain && sameGrant(have.grant(), in.Rule) })
	action, updated := "access.rule.add", ""
	if add {
		if present {
			respond(w, 200, s.accessView(current))
			return
		}
		updated, _, err = withGrantsReplaced(text, nil, []grant{in.Rule})
	} else {
		action = "access.rule.remove"
		if !present {
			fail(w, 404, "not_found", "This rule is no longer in the policy. Refresh to see the rules as they are now.")
			return
		}
		// A rule for the network's own devices never gets this far: no rule
		// sent here may name one of Covee's tags.
		if keptBy(wanted, s.gatewayGrants()) == "gateway" {
			fail(w, 400, "rule_kept", "The Gateway page keeps this rule. Change who may use the destination there.")
			return
		}
		updated, _, err = withGrantsReplaced(text, []grant{in.Rule}, nil)
	}
	if err != nil {
		fail(w, 409, "policy_unreadable", "The policy text can't be read as rules. Correct it under Policy text first.")
		return
	}
	if err := s.upstream.call(r.Context(), "POST", "/api/v1/policy/check", map[string]string{"policy": updated}, nil); err != nil {
		var refused *upstreamError
		if errors.As(err, &refused) && (refused.status == 400 || refused.status == 422) {
			fail(w, 400, "rule_refused", "The coordinator did not accept this rule. Check that every person, tag and address in it exists in this network.")
			return
		}
		upstreamFail(w, err)
		return
	}
	s.mutate(w, r, action, ruleText(in.Rule), func() (any, error) {
		var out wire
		err := s.upstream.call(r.Context(), "PUT", "/api/v1/policy", map[string]string{"policy": updated}, &out)
		if err == nil && out.str("policy") != updated {
			err = &upstreamError{uncertain: true}
		}
		if err != nil {
			return nil, err
		}
		return s.accessView(out), nil
	}, 200)
}

// ruleText is a rule on one line, for the activity record.
func ruleText(g grant) string {
	text := strings.Join(g.Src, ", ") + " → " + strings.Join(g.Dst, ", ") + " (" + strings.Join(g.IP, ", ") + ")"
	if len(text) > 300 {
		text = text[:300]
	}
	return strings.ToValidUTF8(text, "")
}

var portsRE = regexp.MustCompile(`^(?:(?:tcp|udp|sctp):)?(\d{1,5})(?:-(\d{1,5}))?$`)

// ruleProblem says in plain words what is wrong with a rule the page sent,
// or nothing. Headscale's own check of the whole policy follows it.
func ruleProblem(g grant) string {
	if len(g.Src) == 0 || len(g.Dst) == 0 || len(g.IP) == 0 {
		return "A rule says who it is for, what they reach, and on which ports."
	}
	if len(g.Src) > 32 || len(g.Dst) > 32 || len(g.IP) > 32 {
		return "A rule lists at most 32 people, places or ports."
	}
	for _, name := range g.Src {
		if problem := nameProblem(name, false); problem != "" {
			return problem
		}
	}
	for _, name := range g.Dst {
		if problem := nameProblem(name, true); problem != "" {
			return problem
		}
	}
	for _, ports := range g.IP {
		if !validPorts(ports) {
			return ports + " is not a port. Write ports like 443, tcp:22 or 8000-8100."
		}
	}
	return ""
}

// nameProblem checks one name in a rule: who it is for, or what they reach.
func nameProblem(name string, reached bool) string {
	switch {
	case name == "*", name == "autogroup:member", name == "autogroup:tagged":
		return ""
	case name == "autogroup:self", name == internetDestination:
		if reached {
			return ""
		}
		return name + " can be what a rule reaches, not who it is for."
	case strings.HasPrefix(name, coveeTagPrefix):
		return "Covee keeps the rules for the network's own devices."
	case strings.HasPrefix(name, "tag:"):
		if validTags([]string{name}) {
			return ""
		}
	case strings.HasPrefix(name, "group:"):
		if validText(name, 7, 100) && !strings.ContainsAny(name, " \t,") {
			return ""
		}
	case strings.Contains(name, "@"):
		if validText(name, 2, 320) && !strings.ContainsAny(name, " \t,") {
			return ""
		}
	default:
		if _, err := netip.ParsePrefix(name); err == nil {
			return ""
		}
		if _, err := netip.ParseAddr(name); err == nil {
			return ""
		}
	}
	return name + " is not something a rule can name. Use a person, a tag, an address or an address range."
}

func validPorts(ports string) bool {
	if ports == "*" {
		return true
	}
	match := portsRE.FindStringSubmatch(ports)
	if match == nil {
		return false
	}
	low, _ := strconv.Atoi(match[1])
	high := low
	if match[2] != "" {
		high, _ = strconv.Atoi(match[2])
	}
	return low >= 1 && high <= 65535 && low <= high
}

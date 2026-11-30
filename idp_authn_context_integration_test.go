package saml

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

// Authentication context classes used by these end-to-end tests, in addition
// to the rac* class URIs shared with the other IdP tests.
const (
	// racInternetProtocol is the weakest class ranked by
	// DefaultAuthnContextClassStrengths (tier 1).
	racInternetProtocol = "urn:oasis:names:tc:SAML:2.0:ac:classes:InternetProtocol"
	// racKerberos is tier 4 of the default ranking, alongside X509.
	racKerberos = "urn:oasis:names:tc:SAML:2.0:ac:classes:Kerberos"
	// racPreviousSession is not ranked by DefaultAuthnContextClassStrengths:
	// it can only satisfy a request that names it by class.
	racPreviousSession = "urn:oasis:names:tc:SAML:2.0:ac:classes:PreviousSession"
	// racCustomStepup is a deployment-defined class, unknown to the default
	// ranking, that the IdP's explicit AuthnContextClassStrengths ranks.
	racCustomStepup = "https://idp.example.com/ac/classes/stepup-mfa"
	// racCustomDecl names an authentication context declaration rather than
	// a class; the IdP asserts classes and cannot evaluate declarations.
	racCustomDecl = "https://idp.example.com/ac/declarations/hardware-key"
)

// iracSSO drives one federated login through ServeSSO: test.SP sends an
// AuthnRequest carrying requested over the HTTP-Redirect binding, and the
// session provider reports a session whose actual authentication was
// achieved. It returns the recorded HTTP response, which racAssertedClass or
// idpErrResponseFromForm can inspect. OnError must not be called.
func iracSSO(t *testing.T, test *IdentityProviderTest, requested *RequestedAuthnContext, achieved string) *httptest.ResponseRecorder {
	t.Helper()
	test.SP.RequestedAuthnContext = requested
	test.IDP.SessionProvider = &mockSessionProvider{GetSessionFunc: func(_ http.ResponseWriter, _ *http.Request, _ *IdpAuthnRequest) *Session {
		return &Session{ID: "f00df00df00d", UserName: "alice", AuthnContextClassRef: achieved}
	}}
	test.IDP.OnError = func(w http.ResponseWriter, r *http.Request, status int, err error) {
		t.Errorf("OnError called with %d: %v", status, err)
		test.IDP.DefaultOnError(w, r, status, err)
	}
	w := httptest.NewRecorder()
	test.IDP.ServeSSO(w, idpcovSSORequest(t, test))
	assert.Assert(t, is.Equal(http.StatusOK, w.Code), w.Body.String())
	return w
}

// iracStatusAndClass runs iracSSO and returns the top-level status code of
// the posted Response and, on Success, the AuthnContextClassRef of the
// assertion as test.SP parses it (the assertion is encrypted to the SP).
func iracStatusAndClass(t *testing.T, test *IdentityProviderTest, requested *RequestedAuthnContext, achieved string) (status, class string) {
	t.Helper()
	return racAssertedClass(t, test, iracSSO(t, test, requested, achieved))
}

// iracExpectNoAuthnContext drives a login that must fail and checks the full
// protocol failure: a signed Response with Responder/NoAuthnContext, no
// assertion, and the SP's ParseResponse rejecting it with that status.
func iracExpectNoAuthnContext(t *testing.T, test *IdentityProviderTest, requested *RequestedAuthnContext, achieved, message string) {
	t.Helper()
	w := iracSSO(t, test, requested, achieved)
	el, _, _ := idpErrResponseFromForm(t, w.Body.Bytes())
	requestID := el.SelectAttrValue("InResponseTo", "")
	idpErrCheckErrorResponse(t, test, el, requestID, StatusResponder, StatusNoAuthnContext, message)
	idpErrCheckSPRejects(t, test, w.Body.Bytes(), []string{requestID}, StatusResponder)
}

// The request the service provider sends is what the IdP evaluates. The
// RequestedAuthnContext the SP configured must survive the HTTP-Redirect
// binding (deflate, base64, query string) and be parsed back, with every
// class ref and the Comparison, before the assertion is generated.
func TestIDPAuthnContextIntegrationRequestSurvivesRedirectBinding(t *testing.T) {
	test := idpErrNewTest(t)
	test.IDP.EnforceRequestedAuthnContext = true

	requested := &RequestedAuthnContext{
		Comparison:            "minimum",
		AuthnContextClassRefs: []string{racPassword, racX509},
	}
	test.SP.RequestedAuthnContext = requested

	req, err := NewIdpAuthnRequest(&test.IDP, idpcovSSORequest(t, test))
	assert.NilError(t, err)
	assert.NilError(t, req.Validate())
	assert.Assert(t, req.Request.RequestedAuthnContext != nil)
	got := req.Request.RequestedAuthnContext
	assert.Check(t, is.Equal("minimum", got.Comparison))
	assert.Check(t, is.DeepEqual([]string{racPassword, racX509}, got.ClassRefs()))

	// The parsed request really drives enforcement: a session weaker than
	// every requested class is refused through the whole ServeSSO flow,
	// while one at least as strong as one of them is asserted.
	weak := &RequestedAuthnContext{Comparison: "minimum", AuthnContextClassRefs: []string{racX509}}
	iracExpectNoAuthnContext(t, test, weak, racPassword,
		"the requested authentication context cannot be satisfied")

	status, class := iracStatusAndClass(t, test, requested, racX509)
	assert.Check(t, is.Equal(StatusSuccess, status))
	assert.Check(t, is.Equal(racX509, class))
}

// A successful assertion expresses the authentication the user actually
// completed, never one the service provider would have preferred: the
// session's class is asserted verbatim even when the request lists a
// different class that the same comparison also accepts.
func TestIDPAuthnContextIntegrationSuccessAssertsActualAuthentication(t *testing.T) {
	t.Run("minimum accepts and keeps the achieved class", func(t *testing.T) {
		test := idpErrNewTest(t)
		test.IDP.EnforceRequestedAuthnContext = true
		requested := &RequestedAuthnContext{Comparison: "minimum", AuthnContextClassRefs: []string{racPPT}}

		for _, achieved := range []string{racPPT, racKerberos, racSmartcardPKI} {
			status, class := iracStatusAndClass(t, test, requested, achieved)
			assert.Check(t, is.Equal(StatusSuccess, status), "achieved %q", achieved)
			assert.Check(t, is.Equal(achieved, class), "achieved %q", achieved)
		}
	})

	t.Run("maximum accepts and keeps the achieved class", func(t *testing.T) {
		test := idpErrNewTest(t)
		test.IDP.EnforceRequestedAuthnContext = true
		requested := &RequestedAuthnContext{Comparison: "maximum", AuthnContextClassRefs: []string{racX509}}

		for _, achieved := range []string{racInternetProtocol, racPPT, racX509} {
			status, class := iracStatusAndClass(t, test, requested, achieved)
			assert.Check(t, is.Equal(StatusSuccess, status), "achieved %q", achieved)
			assert.Check(t, is.Equal(achieved, class), "achieved %q", achieved)
		}
	})

	t.Run("exact match keeps the achieved class among several requested", func(t *testing.T) {
		test := idpErrNewTest(t)
		test.IDP.EnforceRequestedAuthnContext = true
		requested := &RequestedAuthnContext{Comparison: "exact", AuthnContextClassRefs: []string{racSmartcardPKI, racX509, racPPT}}
		status, class := iracStatusAndClass(t, test, requested, racX509)
		assert.Check(t, is.Equal(StatusSuccess, status))
		assert.Check(t, is.Equal(racX509, class))
	})

	t.Run("the empty-session default is the class actually asserted", func(t *testing.T) {
		// A session that names no class is treated as
		// PasswordProtectedTransport; that compatible default is what the
		// assertion must carry, and it must be evaluated like any class.
		test := idpErrNewTest(t)
		test.IDP.EnforceRequestedAuthnContext = true
		requested := &RequestedAuthnContext{AuthnContextClassRefs: []string{racPPT}}
		status, class := iracStatusAndClass(t, test, requested, "")
		assert.Check(t, is.Equal(StatusSuccess, status))
		assert.Check(t, is.Equal(racPPT, class))
	})
}

// Each of the four comparisons of saml-core §3.3.2.2.1 is exercised through
// the complete request-to-assertion path with the default strength ranking:
// success delivers an assertion with the achieved class, and every
// unsatisfiable combination delivers the protocol failure instead.
func TestIDPAuthnContextIntegrationComparisonSemantics(t *testing.T) {
	cases := []struct {
		name       string
		comparison string
		requested  []string
		achieved   string
		wantOK     bool
	}{
		// exact: string equality against any listed class; strength is ignored.
		{"exact listed", "exact", []string{racX509, racPPT}, racPPT, true},
		{"exact stronger class is not exact", "exact", []string{racPPT}, racSmartcardPKI, false},
		{"exact unranked class matches by name", "exact", []string{racPreviousSession}, racPreviousSession, true},
		{"exact unranked class differs", "exact", []string{racPreviousSession}, racPPT, false},
		{"omitted comparison means exact", "", []string{racPPT}, racPPT, true},

		// minimum: the achieved class is at least as strong as one listed.
		{"minimum equal strength", "minimum", []string{racX509}, racKerberos, true}, // both tier 4
		{"minimum stronger", "minimum", []string{racPPT}, racSmartcardPKI, true},
		{"minimum weaker", "minimum", []string{racX509}, racPPT, false},
		{"minimum one listed class is weak enough", "minimum", []string{racX509, racPassword}, racPPT, true},
		{"minimum unranked achieved only matches by name", "minimum", []string{racPreviousSession}, racPreviousSession, true},
		{"minimum unranked achieved cannot be ranked", "minimum", []string{racX509}, racPreviousSession, false},
		{"minimum unranked requested does not rank", "minimum", []string{racPreviousSession}, racSmartcardPKI, false},

		// maximum: the achieved class is no stronger than one listed.
		{"maximum weaker", "maximum", []string{racX509}, racPPT, true},
		{"maximum equal", "maximum", []string{racX509}, racKerberos, true},
		{"maximum too strong", "maximum", []string{racPPT}, racX509, false},
		{"maximum unranked achieved only matches by name", "maximum", []string{racPreviousSession}, racPreviousSession, true},
		{"maximum unranked achieved cannot be ranked", "maximum", []string{racX509}, racPreviousSession, false},

		// better (errata E65 reading): strictly stronger than EVERY listed
		// class, all of which must be ranked.
		{"better strictly stronger than all", "better", []string{racX509, racPassword}, racSmartcardPKI, true},
		{"better equal strength is not better", "better", []string{racX509}, racKerberos, false},
		{"better weaker", "better", []string{racPPT}, racPassword, false},
		{"better one unranked requested class", "better", []string{racX509, racPreviousSession}, racSmartcardPKI, false},
		{"better unranked achieved class", "better", []string{racX509}, racPreviousSession, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			test := idpErrNewTest(t)
			test.IDP.EnforceRequestedAuthnContext = true
			requested := &RequestedAuthnContext{Comparison: tc.comparison, AuthnContextClassRefs: tc.requested}
			if tc.wantOK {
				status, class := iracStatusAndClass(t, test, requested, tc.achieved)
				assert.Check(t, is.Equal(StatusSuccess, status))
				assert.Check(t, is.Equal(tc.achieved, class))
			} else {
				iracExpectNoAuthnContext(t, test, requested, tc.achieved,
					"the requested authentication context cannot be satisfied")
			}
		})
	}
}

// A custom, deployment-defined authentication level takes part in the
// negotiation once the IdP's public AuthnContextClassStrengths ranks it, and
// the assertion then protects that identity claim: the custom class is
// asserted verbatim. The explicit configuration is a separate map from the
// compatible default ranking, so a custom class left unranked keeps its
// name-only semantics.
func TestIDPAuthnContextIntegrationCustomStrengths(t *testing.T) {
	requested := &RequestedAuthnContext{Comparison: "better", AuthnContextClassRefs: []string{racX509}}

	t.Run("explicitly ranked custom class is asserted", func(t *testing.T) {
		test := idpErrNewTest(t)
		test.IDP.EnforceRequestedAuthnContext = true
		strengths := DefaultAuthnContextClassStrengths()
		strengths[racCustomStepup] = 10 // above the highest default tier (SmartcardPKI = 5)
		test.IDP.AuthnContextClassStrengths = strengths

		status, class := iracStatusAndClass(t, test, requested, racCustomStepup)
		assert.Check(t, is.Equal(StatusSuccess, status))
		assert.Check(t, is.Equal(racCustomStepup, class))
	})

	t.Run("unranked custom class cannot satisfy a ranked comparison", func(t *testing.T) {
		// With the default ranking only, the custom class is unknown:
		// "better" needs every class ranked, so the IdP must refuse rather
		// than guess its strength.
		test := idpErrNewTest(t)
		test.IDP.EnforceRequestedAuthnContext = true
		iracExpectNoAuthnContext(t, test, requested, racCustomStepup,
			"the requested authentication context cannot be satisfied")
	})

	t.Run("explicit ranking overrides the default boundary", func(t *testing.T) {
		// In the default ranking SmartcardPKI (tier 5) is "better" than X509
		// (tier 4). A deployment that ranks SmartcardPKI below X509 changes
		// that outcome without touching DefaultAuthnContextClassStrengths.
		customStrengths := map[string]int{
			racPPT:          3,
			racX509:         5,
			racSmartcardPKI: 2,
		}
		requested := &RequestedAuthnContext{Comparison: "better", AuthnContextClassRefs: []string{racX509}}

		test := idpErrNewTest(t)
		test.IDP.EnforceRequestedAuthnContext = true
		test.IDP.AuthnContextClassStrengths = customStrengths
		// With the default ranking this would succeed (5 > 4); the explicit
		// ranking makes SmartcardPKI weaker than X509, so "better" fails.
		iracExpectNoAuthnContext(t, test, requested, racSmartcardPKI,
			"the requested authentication context cannot be satisfied")

		// "minimum" uses the same explicit ordering in the other direction:
		// X509 at strength 5 satisfies a minimum of SmartcardPKI at 2, which
		// the default ranking would also accept but for different numbers.
		test = idpErrNewTest(t)
		test.IDP.EnforceRequestedAuthnContext = true
		test.IDP.AuthnContextClassStrengths = customStrengths
		minimum := &RequestedAuthnContext{Comparison: "minimum", AuthnContextClassRefs: []string{racSmartcardPKI}}
		status, class := iracStatusAndClass(t, test, minimum, racX509)
		assert.Check(t, is.Equal(StatusSuccess, status))
		assert.Check(t, is.Equal(racX509, class))
	})

	t.Run("explicit map is independent of the default ranking", func(t *testing.T) {
		// A bespoke map does not inherit any default tier: classes not in
		// the configured map are unranked even if DefaultAuthnContextClassStrengths
		// would rank them, while equality by name still applies.
		test := idpErrNewTest(t)
		test.IDP.EnforceRequestedAuthnContext = true
		test.IDP.AuthnContextClassStrengths = map[string]int{
			racCustomStepup: 2,
			racPPT:          1,
		}
		minimum := &RequestedAuthnContext{Comparison: "minimum", AuthnContextClassRefs: []string{racPPT}}

		// X509 is ranked by the default map but absent here: not ranked, so
		// "minimum" against PPT fails even though defaults would pass it.
		iracExpectNoAuthnContext(t, test, minimum, racX509,
			"the requested authentication context cannot be satisfied")
		// The custom class, ranked in this map, does satisfy it.
		status, class := iracStatusAndClass(t, test, minimum, racCustomStepup)
		assert.Check(t, is.Equal(StatusSuccess, status))
		assert.Check(t, is.Equal(racCustomStepup, class))
		// And the package default is untouched: another IdP without an
		// explicit map still sees X509 as stronger than PPT.
		assert.Check(t, DefaultAuthnContextClassStrengths()[racX509] > DefaultAuthnContextClassStrengths()[racPPT])
	})
}

// When enforcement is off (the compatible default), RequestedAuthnContext is
// entirely ignored: any session class, or the empty-session PPT default, is
// asserted whatever the request asked for. The boundary with the explicit
// EnforceRequestedAuthnContext configuration is the behaviour difference.
func TestIDPAuthnContextIntegrationEnforcementBoundary(t *testing.T) {
	requested := &RequestedAuthnContext{Comparison: "exact", AuthnContextClassRefs: []string{racX509}}

	t.Run("not enforced: the request is ignored", func(t *testing.T) {
		test := idpErrNewTest(t)
		// A class that "exact X509" would reject is asserted anyway,
		// including a custom class the IdP has no ranking for.
		status, class := iracStatusAndClass(t, test, requested, racCustomStepup)
		assert.Check(t, is.Equal(StatusSuccess, status))
		assert.Check(t, is.Equal(racCustomStepup, class))

		status, class = iracStatusAndClass(t, test, requested, "")
		assert.Check(t, is.Equal(StatusSuccess, status))
		assert.Check(t, is.Equal(racPPT, class))
	})

	t.Run("enforced: the same request fails", func(t *testing.T) {
		test := idpErrNewTest(t)
		test.IDP.EnforceRequestedAuthnContext = true
		iracExpectNoAuthnContext(t, test, requested, racCustomStepup,
			"the requested authentication context cannot be satisfied")
	})
}

// An unknown Comparison is the requester's mistake, not an authentication the
// IdP cannot perform: ServeSSO answers Requester with no second-level status,
// rather than Responder/NoAuthnContext.
func TestIDPAuthnContextIntegrationUnknownComparisonIsRequesterError(t *testing.T) {
	test := idpErrNewTest(t)
	test.IDP.EnforceRequestedAuthnContext = true
	requested := &RequestedAuthnContext{Comparison: "stronger", AuthnContextClassRefs: []string{racPPT}}

	w := iracSSO(t, test, requested, racPPT)
	el, _, _ := idpErrResponseFromForm(t, w.Body.Bytes())
	requestID := el.SelectAttrValue("InResponseTo", "")
	idpErrCheckErrorResponse(t, test, el, requestID, StatusRequester, "",
		`unsupported RequestedAuthnContext Comparison "stronger"`)
	idpErrCheckSPRejects(t, test, w.Body.Bytes(), []string{requestID}, StatusRequester)
}

// A request that names only AuthnContextDeclRefs can never be satisfied: the
// IdP asserts classes and cannot judge a declaration. It answers
// Responder/NoAuthnContext through the full flow, including when the session
// carries a strong, explicitly ranked class.
func TestIDPAuthnContextIntegrationDeclarationOnlyRequestFails(t *testing.T) {
	test := idpErrNewTest(t)
	test.IDP.EnforceRequestedAuthnContext = true
	strengths := DefaultAuthnContextClassStrengths()
	strengths[racCustomStepup] = 10
	test.IDP.AuthnContextClassStrengths = strengths
	requested := &RequestedAuthnContext{
		Comparison:           "exact",
		AuthnContextDeclRefs: []string{racCustomDecl},
	}
	iracExpectNoAuthnContext(t, test, requested, racCustomStepup,
		"requested authentication context declarations are not supported")
}

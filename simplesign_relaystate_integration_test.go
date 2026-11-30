package saml

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	dsig "github.com/russellhaering/goxmldsig"
	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

// This file is an end-to-end integration test of the RelayState carried by
// the HTTP-POST-SimpleSign binding. It drives only the public interfaces
// (the Make*/SimpleSign form generators, the IdentityProvider and
// ServiceProvider request handlers) and the test-only signing materials in
// testdata, never a production key.
//
// The property under test is that the RelayState has one meaning from start
// to finish: the raw bytes the business caller hands to the form generator
// are the bytes the detached signature is computed over, and the bytes the
// receiving side delivers to its caller are those same bytes. The HTML
// attribute and application/x-www-form-urlencoded representations the value
// passes through on the wire must not widen what the signature authenticates.
// A message whose representation no longer matches the signed content fails
// verification and delivers no trusted state, whatever message type it is.

// byteSensitiveRelayStates exercises every representation change a
// RelayState undergoes in a SimpleSign round trip:
//
//   - '+' is percent-encoded in the form body and would collapse to a space
//     if a receiver read a query string instead of the POST body;
//   - '&', '=' and '#' delimit form fields, query pairs and URL fragments;
//   - '%' starts a percent escape;
//   - '"', '<' and '>' are HTML escaped in the form value attribute;
//   - the tab and newline are control characters a form must still carry;
//   - the UTF-8 sequences are multibyte and non-ASCII.
//
// Each is well under MaxRelayStateLength (80 bytes).
var byteSensitiveRelayStates = []string{
	"plus + space",
	"a&b=c",
	"100%done#frag?x=1",
	`quote"less<than>greater&`,
	"tab\tand\nnewline",
	"héllo→世界🌧",
}

// formRoundTrip parses the hidden controls of an HTML form the way a browser
// would, re-encodes them as an application/x-www-form-urlencoded POST body,
// and returns the request a peer receives. Going through the generated form
// (rather than reusing the in-memory values) ensures the test really crosses
// the HTML attribute and form encoding boundaries.
func formRoundTrip(t *testing.T, form []byte) *http.Request {
	t.Helper()
	action, fields := formFields(t, form)
	return simpleSignPost(t, action, fields)
}

// TestSimpleSignRelayStateSSORoundTrip follows a RelayState through the whole
// single sign-on exchange over HTTP-POST-SimpleSign:
//
//  1. the SP generates the AuthnRequest form, signing the caller's RelayState;
//  2. the IdP receives the POST, verifies the SimpleSign signature and keeps
//     the authenticated RelayState to send back;
//  3. the IdP generates the SimpleSign Response form to the ACS, again
//     signing that RelayState;
//  4. the SP verifies the response and accepts the assertion only if the
//     RelayState the signature covers is byte-for-byte the original one.
func TestSimpleSignRelayStateSSORoundTrip(t *testing.T) {
	for _, relayState := range byteSensitiveRelayStates {
		t.Run(relayState, func(t *testing.T) {
			test := newSimpleSignIDPTest(t)
			// Ask for a SimpleSign response, so the RelayState crosses the
			// IdP's SimpleSign form generator as well.
			test.SP.AssertionConsumerServiceBindings = []string{HTTPPostSimpleSignBinding}

			authReq, err := test.SP.MakeAuthenticationRequest(
				test.SP.GetSSOBindingLocation(HTTPPostSimpleSignBinding),
				HTTPPostSimpleSignBinding, HTTPPostSimpleSignBinding)
			assert.NilError(t, err)
			form, err := authReq.SimpleSign(relayState, &test.SP)
			assert.NilError(t, err)

			// Stage 1 -> 2: the IdP receives the request form.
			idpReq := formRoundTrip(t, form)
			parsed, err := NewIdpAuthnRequest(&test.IDP, idpReq)
			assert.NilError(t, err)
			assert.NilError(t, parsed.Validate())
			// The RelayState delivered to the IdP application is exactly the
			// one the SP signed, after both the HTML and form encodings.
			assert.Equal(t, parsed.RelayState, relayState)
			assert.Assert(t, bytes.Equal([]byte(relayState), []byte(parsed.RelayState)))

			// A real session makes ServeSSO produce the response form.
			assert.NilError(t, DefaultAssertionMaker{}.MakeAssertion(parsed,
				&Session{ID: "s", UserName: "alice"}))
			w := httptest.NewRecorder()
			assert.NilError(t, DefaultResponseWriter{}.WriteResponse(w, parsed))
			assert.Equal(t, http.StatusOK, w.Code, w.Body.String())

			// Stage 3 -> 4: the SP receives the IdP's response form.
			acsReq := formRoundTrip(t, w.Body.Bytes())
			_, fields := formFields(t, w.Body.Bytes())
			assert.Check(t, fields.Get("Signature") != "")
			assert.Check(t, is.Equal(dsig.RSASHA256SignatureMethod, fields.Get("SigAlg")))
			assertion, err := test.SP.ParseResponse(acsReq, []string{authReq.ID})
			if err != nil {
				t.Fatalf("ParseResponse: %v", spcovPrivateErr(t, err))
			}
			assert.Check(t, is.Equal("alice", assertionUID(assertion)))
			// The value arriving at the ACS is still the original bytes.
			assert.Equal(t, acsReq.PostForm.Get("RelayState"), relayState)

			// The form representation must not widen the authenticated
			// content: changing the RelayState after signing, in any of its
			// special bytes, breaks verification and delivers no assertion.
			tampered := cloneFields(fields)
			tampered.Set("RelayState", relayState+"x")
			_, err = test.SP.ParseResponse(
				simpleSignPost(t, test.SP.AcsURL.String(), tampered),
				[]string{authReq.ID})
			assert.Assert(t, err != nil)
			assert.ErrorContains(t, spcovPrivateErr(t, err), "verification error")

			// Dropping the signed RelayState control is equally rejected.
			withoutRelayState := cloneFields(fields)
			withoutRelayState.Del("RelayState")
			_, err = test.SP.ParseResponse(
				simpleSignPost(t, test.SP.AcsURL.String(), withoutRelayState),
				[]string{authReq.ID})
			assert.Assert(t, err != nil)
			assert.ErrorContains(t, spcovPrivateErr(t, err), "verification error")
		})
	}
}

// TestSimpleSignRelayStateSSOEmptyAndAbsent pins the two "no value" cases,
// which must not be conflated: an empty RelayState control is part of the
// signed content, while an absent control leaves the RelayState out of the
// signature entirely.
func TestSimpleSignRelayStateSSOEmptyAndAbsent(t *testing.T) {
	test := newSimpleSignIDPTest(t)
	test.SP.AssertionConsumerServiceBindings = []string{HTTPPostSimpleSignBinding}

	authReq, err := test.SP.MakeAuthenticationRequest(
		test.SP.GetSSOBindingLocation(HTTPPostSimpleSignBinding),
		HTTPPostSimpleSignBinding, HTTPPostSimpleSignBinding)
	assert.NilError(t, err)
	// The generators render no RelayState control for an empty value, so the
	// signature covers none, and the IdP hands back an empty RelayState.
	form, err := authReq.SimpleSign("", &test.SP)
	assert.NilError(t, err)
	assert.Check(t, !strings.Contains(string(form), `name="RelayState"`))

	parsed, err := NewIdpAuthnRequest(&test.IDP, formRoundTrip(t, form))
	assert.NilError(t, err)
	assert.NilError(t, parsed.Validate())
	assert.Equal(t, parsed.RelayState, "")
	assert.NilError(t, DefaultAssertionMaker{}.MakeAssertion(parsed,
		&Session{ID: "s", UserName: "alice"}))

	w := httptest.NewRecorder()
	assert.NilError(t, DefaultResponseWriter{}.WriteResponse(w, parsed))
	assert.Check(t, !strings.Contains(w.Body.String(), `name="RelayState"`), w.Body.String())
	_, err = test.SP.ParseResponse(formRoundTrip(t, w.Body.Bytes()), []string{authReq.ID})
	if err != nil {
		t.Fatalf("ParseResponse: %v", spcovPrivateErr(t, err))
	}

	// An empty RelayState control that appears after the signature was made
	// without one changes the signed content and is rejected.
	_, fields := formFields(t, w.Body.Bytes())
	withEmpty := cloneFields(fields)
	withEmpty.Set("RelayState", "")
	_, err = test.SP.ParseResponse(
		simpleSignPost(t, test.SP.AcsURL.String(), withEmpty),
		[]string{authReq.ID})
	assert.Assert(t, err != nil)
	assert.ErrorContains(t, spcovPrivateErr(t, err), "verification error")
}

// TestSimpleSignRelayStateFailureDeliversNoTrustedState checks, at both
// receiving ends, that a request whose form representation no longer matches
// the detached signature is refused and that the caller never receives a
// trusted message or RelayState from it. Only the local test key signs; the
// tampered variants reuse the valid form so no extra key material is needed.
func TestSimpleSignRelayStateFailureDeliversNoTrustedState(t *testing.T) {
	const relayState = "state with + plus & ampersand"

	t.Run("IdP rejects a tampered AuthnRequest", func(t *testing.T) {
		test := newSimpleSignIDPTest(t)
		authReq, err := test.SP.MakeAuthenticationRequest(
			test.IDP.SSOURL.String(), HTTPPostSimpleSignBinding, HTTPPostBinding)
		assert.NilError(t, err)
		form, err := authReq.SimpleSign(relayState, &test.SP)
		assert.NilError(t, err)
		_, valid := formFields(t, form)

		cases := []struct {
			name   string
			change func(url.Values)
			query  string
		}{
			{"relay state changed", func(v url.Values) { v.Set("RelayState", relayState+"x") }, ""},
			{"relay state removed", func(v url.Values) { v.Del("RelayState") }, ""},
			{"relay state moved to the query", func(v url.Values) { v.Del("RelayState") },
				"RelayState=" + url.QueryEscape(relayState)},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				v := cloneFields(valid)
				tc.change(v)
				target := test.IDP.SSOURL.String()
				if tc.query != "" {
					target += "?" + tc.query
				}

				idpReq, parseErr := NewIdpAuthnRequest(&test.IDP, simpleSignPost(t, target, v))
				if parseErr != nil {
					// A malformed message never reaches the application.
					assert.Check(t, idpReq == nil)
					return
				}
				validateErr := idpReq.Validate()
				assert.Assert(t, validateErr != nil)
				// Even though the form carried a RelayState, the failed
				// request must not be marked authenticated.
				assert.Check(t, !idpReq.RequestSigned)

				// ServeSSO answers 400 and writes no response form, so the
				// browser is never sent any trusted state.
				w := httptest.NewRecorder()
				test.IDP.ServeSSO(w, simpleSignPost(t, target, cloneFields(v)))
				assert.Check(t, is.Equal(http.StatusBadRequest, w.Code))
				assert.Check(t, !strings.Contains(w.Body.String(), "SAMLResponse"))
			})
		}
	})

	t.Run("SP rejects a tampered LogoutResponse", func(t *testing.T) {
		e := spcovSetup(t)
		// The IdP signs the LogoutResponse with the key the SP trusts.
		valid := simpleSignMsg{
			param:      "SAMLResponse",
			xml:        e.unsignedLogoutResponse(t),
			relayState: strPtr(relayState),
			sigAlg:     dsig.RSASHA256SignatureMethod,
			key:        e.idpKey,
		}
		fields := valid.values(t)

		// The well-formed, signed response is accepted.
		assert.NilError(t, e.sp.ValidateLogoutResponseRequest(
			simpleSignPost(t, e.sp.SloURL.String(), fields)))

		// Changing the RelayState the signature covers delivers no trusted
		// LogoutResponse.
		tampered := cloneFields(fields)
		tampered.Set("RelayState", relayState+"x")
		err := e.sp.ValidateLogoutResponseRequest(
			simpleSignPost(t, e.sp.SloURL.String(), tampered))
		assert.Assert(t, err != nil)
		assert.ErrorContains(t, spcovPrivateErr(t, err), "verification error")

		// So does dropping the RelayState control altogether.
		removed := cloneFields(fields)
		removed.Del("RelayState")
		err = e.sp.ValidateLogoutResponseRequest(
			simpleSignPost(t, e.sp.SloURL.String(), removed))
		assert.Assert(t, err != nil)
		assert.ErrorContains(t, spcovPrivateErr(t, err), "verification error")
	})
}

// cloneFields returns an independent copy of the form fields v so a test can
// mutate it without disturbing the original, valid form.
func cloneFields(v url.Values) url.Values {
	out := url.Values{}
	for key, values := range v {
		out[key] = append([]string(nil), values...)
	}
	return out
}

// TestSimpleSignRelayStateSLORoundTrip follows a RelayState through
// SP-initiated single logout over HTTP-POST-SimpleSign. The IdP cannot emit a
// SimpleSign logout message, so it answers with an enveloped-signed
// HTTP-POST LogoutResponse that still carries the same RelayState; the SP
// must accept that response by its own message type.
func TestSimpleSignRelayStateSLORoundTrip(t *testing.T) {
	for _, relayState := range byteSensitiveRelayStates {
		t.Run(relayState, func(t *testing.T) {
			test := newSimpleSignIDPTest(t)
			test.IDP.LogoutURL = mustParseURL("https://idp.example.com/saml/slo")
			// The IdP must advertise a SimpleSign SLO endpoint so the SP's
			// MakeSimpleSignLogoutRequest can address it.
			test.IDP.LogoutBindings = []string{HTTPPostSimpleSignBinding, HTTPPostBinding, HTTPRedirectBinding}
			// The SP offers SimpleSign at its SLO endpoint and HTTP-POST as
			// the binding the IdP is allowed to answer with.
			test.SP.LogoutBindings = []string{HTTPPostSimpleSignBinding, HTTPPostBinding}
			test.SP.SloURL = mustParseURL("https://sp.example.com/saml2/slo")
			test.SP.IgnoreCertificateExpiry = true
			// Re-bind the SP to the IdP metadata that now includes SLO.
			test.SP.IDPMetadata = test.IDP.Metadata()

			logoutReq, err := test.SP.MakeSimpleSignLogoutRequest(
				"alice@example.com", relayState, WithSessionIndex("session-index-1"))
			assert.NilError(t, err)

			// The IdP parses and authenticates the SimpleSign LogoutRequest.
			idpLogout, err := NewIdpLogoutRequest(&test.IDP, formRoundTrip(t, logoutReq))
			assert.NilError(t, err)
			assert.Check(t, is.Equal(HTTPPostSimpleSignBinding, idpLogout.Binding))
			assert.NilError(t, idpLogout.Validate())
			assert.Check(t, is.Equal(relayState, idpLogout.RelayState))
			assert.Assert(t, bytes.Equal([]byte(relayState), []byte(idpLogout.RelayState)))

			// The IdP's answer is an HTTP-POST form with an enveloped XML
			// signature and the unchanged RelayState.
			w := httptest.NewRecorder()
			assert.NilError(t, idpLogout.WriteLogoutResponse(
				w, idpLogout.MakeLogoutResponse(StatusSuccess)))
			assert.Equal(t, http.StatusOK, w.Code, w.Body.String())
			assert.Check(t, strings.Contains(w.Body.String(), `name="RelayState"`))

			spReq := formRoundTrip(t, w.Body.Bytes())
			assert.Check(t, is.Equal(relayState, spReq.PostForm.Get("RelayState")))
			// It is a plain HTTP-POST message: no SimpleSign controls.
			assert.Check(t, is.Equal("", spReq.PostForm.Get("SigAlg")))
			resp, err := test.SP.ParseLogoutResponse(spReq, []string{idpLogout.Request.ID})
			assert.NilError(t, err)
			assert.Check(t, is.Equal(StatusSuccess, resp.Status.StatusCode.Value))
			assert.Check(t, is.Equal(idpLogout.Request.ID, resp.InResponseTo))
		})
	}
}

// TestSimpleSignMessageTypesStayDistinct verifies that the form's
// SAMLRequest/SAMLResponse control decides the message type that is parsed,
// so a signed message cannot be accepted as the wrong kind. A LogoutRequest
// posted as SAMLResponse and vice versa must fail.
func TestSimpleSignMessageTypesStayDistinct(t *testing.T) {
	e := spcovSetup(t)
	slo := e.sp.SloURL.String()
	const relayState = "rs"

	logoutRequestXML := spcovSerialize(t, e.logoutRequest().Element())
	logoutResponseXML := e.unsignedLogoutResponse(t)
	// Both messages are signed by the IdP, the key the SP trusts.
	requestMsg := simpleSignMsg{
		param: "SAMLRequest", xml: logoutRequestXML,
		relayState: strPtr(relayState), sigAlg: dsig.RSASHA256SignatureMethod, key: e.idpKey,
	}
	responseMsg := simpleSignMsg{
		param: "SAMLResponse", xml: logoutResponseXML,
		relayState: strPtr(relayState), sigAlg: dsig.RSASHA256SignatureMethod, key: e.idpKey,
	}

	// The well-formed messages are accepted under their own message types.
	logoutReq, err := e.sp.ValidateLogoutRequest(simpleSignPost(t, slo, requestMsg.values(t)))
	assert.NilError(t, err)
	assert.Check(t, logoutReq != nil)
	assert.NilError(t, e.sp.ValidateLogoutResponseRequest(
		simpleSignPost(t, slo, responseMsg.values(t))))

	// Re-signing a LogoutRequest's XML under the SAMLResponse control still
	// leaves a LogoutRequest root, which the response parser must reject
	// rather than accepting it as a LogoutResponse.
	asResponse := simpleSignMsg{
		param: "SAMLResponse", xml: logoutRequestXML,
		relayState: strPtr(relayState), sigAlg: dsig.RSASHA256SignatureMethod, key: e.idpKey,
	}
	err = e.sp.ValidateLogoutResponseRequest(simpleSignPost(t, slo, asResponse.values(t)))
	assert.Assert(t, err != nil)

	// The same in the other direction: a LogoutResponse delivered as a
	// SAMLRequest is not accepted as a LogoutRequest.
	asRequest := simpleSignMsg{
		param: "SAMLRequest", xml: logoutResponseXML,
		relayState: strPtr(relayState), sigAlg: dsig.RSASHA256SignatureMethod, key: e.idpKey,
	}
	_, err = e.sp.ValidateLogoutRequest(simpleSignPost(t, slo, asRequest.values(t)))
	assert.Assert(t, err != nil)
}

// TestSimpleSignRelayStateSignedContentIsRawValue proves the signature is
// computed over the raw RelayState string, not its form-encoded
// representation: the detached signature verifies against the octet string
// built with the decoded value, and a '+' that survived the form as a literal
// plus (not a space) is what the signature covers.
func TestSimpleSignRelayStateSignedContentIsRawValue(t *testing.T) {
	e := spcovSetup(t)
	const relayState = "a+b c&d=e"
	msg := simpleSignMsg{
		param: "SAMLResponse", xml: e.unsignedLogoutResponse(t),
		relayState: strPtr(relayState), sigAlg: dsig.RSASHA256SignatureMethod, key: e.idpKey,
	}
	fields := msg.values(t)

	// On the wire the plus and ampersand are percent-encoded.
	rawBody := fields.Encode()
	assert.Check(t, strings.Contains(rawBody, "RelayState=a%2Bb+c%26d%3De"), rawBody)

	// But the receiver parses them back to the original value before
	// building the signed content.
	req := simpleSignPost(t, e.sp.SloURL.String(), fields)
	assert.NilError(t, req.ParseForm())
	m, err := parseSimpleSignRequest(req, "SAMLResponse")
	assert.NilError(t, err)
	assert.Equal(t, m.RelayState, relayState)
	assert.Check(t, m.HasRelayState)

	// The authenticated octet string embeds the raw RelayState, never its
	// percent-encoded form, and the detached signature verifies over it.
	signed := string(m.signedContent())
	assert.Check(t, strings.Contains(signed, "&RelayState="+relayState+"&SigAlg="), signed)
	assert.Check(t, !strings.Contains(signed, "a%2Bb"), signed)
	assert.NilError(t, e.sp.verifySimpleSignSignature(m))
	assert.NilError(t, e.sp.ValidateLogoutResponseRequest(
		simpleSignPost(t, e.sp.SloURL.String(), cloneFields(fields))))

	// A space substituted for the literal '+' (the classic query-string
	// confusion) makes the verified content differ from the signed one.
	confused := cloneFields(fields)
	confused.Set("RelayState", strings.Replace(relayState, "+", " ", 1))
	err = e.sp.ValidateLogoutResponseRequest(
		simpleSignPost(t, e.sp.SloURL.String(), confused))
	assert.Assert(t, err != nil)
	assert.ErrorContains(t, spcovPrivateErr(t, err), "verification error")
}

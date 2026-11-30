package saml

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

// Tests for the explanation of the assertion consumer service (ACS) choice
// (issue #806 follow-up): which service provider metadata, which
// SPSSODescriptor in it, which endpoint, and by which rule the Response's
// destination was chosen. The explanation must describe the endpoint the
// Response is sent to, and no other.

// acsselExplainMetadata returns SP metadata whose SPSSODescriptors are the
// given lists of assertion consumer services, so that a test can place the
// same locations and indexes in more than one descriptor.
func acsselExplainMetadata(descriptors ...[]IndexedEndpoint) *EntityDescriptor {
	md := &EntityDescriptor{EntityID: "https://sp.example.com/saml2/metadata"}
	for _, acs := range descriptors {
		md.SPSSODescriptors = append(md.SPSSODescriptors, SPSSODescriptor{AssertionConsumerServices: acs})
	}
	return md
}

// The explanation of a request that names no ACS is the saml-metadata
// §2.2.3 default, and it names the endpoint the request holds.
func TestIDPACSSelectionExplainsDefault(t *testing.T) {
	tr := true
	req := IdpAuthnRequest{ServiceProviderMetadata: acsselExplainMetadata([]IndexedEndpoint{
		{Binding: HTTPPostBinding, Location: "https://sp.example.com/acs-not-default", Index: 0, IsDefault: acsselBool(false)},
		{Binding: HTTPPostBinding, Location: "https://sp.example.com/acs-default", Index: 1, IsDefault: &tr},
		{Binding: HTTPPostBinding, Location: "https://sp.example.com/acs-default-2", Index: 2, IsDefault: &tr},
	})}
	assert.NilError(t, req.getACSEndpoint())

	sel := req.ACSSelection
	ok := sel != nil
	assert.Assert(t, ok)
	assert.Check(t, is.Equal("https://sp.example.com/saml2/metadata", sel.EntityID))
	assert.Check(t, is.Equal(0, sel.SPSSODescriptorIndex))
	assert.Assert(t, sel.Endpoint != nil)
	assert.Check(t, sel.Endpoint == req.ACSEndpoint, "the explanation names a different endpoint than the one the Response goes to")
	assert.Check(t, is.Equal(req.ACSEndpoint.Binding, sel.Binding))
	assert.Check(t, is.Equal("https://sp.example.com/acs-default", sel.Endpoint.Location))
	assert.Check(t, is.Equal(1, sel.Endpoint.Index))
	assert.Check(t, is.Equal(ACSSelectedByDefaultIsDefaultTrue, sel.Basis))
	assert.Check(t, is.Equal("", sel.RequestIndex))
	assert.Check(t, is.Equal("", sel.RequestURL))

	// The explanation names the chosen endpoint and no other.
	text := sel.String()
	assert.Check(t, strings.Contains(text, `"https://sp.example.com/acs-default"`))
	assert.Check(t, !strings.Contains(text, "acs-not-default"))
}

// With several SPSSODescriptors, the explanation names the one the
// endpoint actually came from, so that a location or index listed in more
// than one can be traced.
func TestIDPACSSelectionExplainsDescriptorIndex(t *testing.T) {
	first := []IndexedEndpoint{
		{Binding: HTTPPostBinding, Location: acsselURL, Index: 1},
	}
	second := []IndexedEndpoint{
		{Binding: HTTPPostBinding, Location: "https://sp.example.com/acs-second", Index: 7},
	}
	req := IdpAuthnRequest{
		Request:                 AuthnRequest{AssertionConsumerServiceIndex: "7"},
		ServiceProviderMetadata: acsselExplainMetadata(first, second),
	}
	assert.NilError(t, req.getACSEndpoint())

	sel := req.ACSSelection
	ok := sel != nil
	assert.Assert(t, ok)
	assert.Check(t, is.Equal(1, sel.SPSSODescriptorIndex))
	assert.Check(t, is.Equal("https://sp.example.com/acs-second", sel.Endpoint.Location))
	assert.Check(t, sel.Endpoint == req.ACSEndpoint)
	assert.Check(t, is.Equal("7", sel.RequestIndex))
	assert.Check(t, is.Equal(ACSSelectedByIndex, sel.Basis))
	// The descriptor named is the one the endpoint is in.
	assert.Check(t, sel.SPSSODescriptor == req.SPSSODescriptor)
	assert.Check(t, is.DeepEqual(second, sel.SPSSODescriptor.AssertionConsumerServices))
}

// A request that names the ACS by URL is explained as such, and says
// whether StrictACSBinding applied.
func TestIDPACSSelectionExplainsURL(t *testing.T) {
	req := IdpAuthnRequest{
		Request: AuthnRequest{
			AssertionConsumerServiceURL: acsselURL,
			ProtocolBinding:             HTTPPostBinding,
		},
		ServiceProviderMetadata: acsselExplainMetadata([]IndexedEndpoint{
			{Binding: HTTPArtifactBinding, Location: acsselURL, Index: 0},
			{Binding: HTTPPostBinding, Location: acsselURL, Index: 1},
		}),
	}
	assert.NilError(t, req.getACSEndpoint())

	sel := req.ACSSelection
	ok := sel != nil
	assert.Assert(t, ok)
	assert.Check(t, is.Equal(ACSSelectedByURL, sel.Basis))
	assert.Check(t, is.Equal(acsselURL, sel.RequestURL))
	assert.Check(t, is.Equal(HTTPPostBinding, sel.Endpoint.Binding))
	assert.Check(t, sel.Endpoint == req.ACSEndpoint)
	assert.Check(t, !sel.StrictACSBinding)
}

// The explanation for a validated request names the endpoint the Response
// is sent to.
func TestIDPACSSelectionMatchesResponseDestination(t *testing.T) {
	test, _ := acsselNewTest(t,
		IndexedEndpoint{Binding: HTTPPostBinding, Location: acsselURL, Index: 1},
	)
	var got ACSSelection
	var gotEndpoint *IndexedEndpoint
	test.IDP.ResponseWriter = idpErrResponseWriterFunc(func(w http.ResponseWriter, req *IdpAuthnRequest) error {
		got = *req.ACSSelection
		gotEndpoint = req.ACSEndpoint
		w.WriteHeader(http.StatusNoContent)
		return nil
	})
	w := httptest.NewRecorder()
	test.IDP.ServeSSO(w, acsselRequest(t, test, acsselURL, "", nil))
	assert.Check(t, is.Equal(http.StatusNoContent, w.Code), w.Body.String())

	assert.Assert(t, got.Endpoint != nil)
	assert.Check(t, got.Endpoint == gotEndpoint, "the explanation and ACSEndpoint diverge")
	assert.Check(t, is.Equal(acsselURL, got.Endpoint.Location))
}

// An IdP-initiated request is explained by the default rule too.
func TestIDPACSSelectionExplainsIdpInitiated(t *testing.T) {
	tr := true
	test, _ := acsselNewTest(t,
		IndexedEndpoint{Binding: HTTPPostBinding, Location: acsselURL, Index: 0},
		IndexedEndpoint{Binding: HTTPPostBinding, Location: acsselPostURL, Index: 1, IsDefault: &tr},
	)
	r := httptest.NewRequest("GET", "https://idp.example.com/login", nil)
	req, err := test.IDP.NewIdpInitiatedRequest(r, test.SP.MetadataURL.String(), "")
	assert.NilError(t, err)

	sel := req.ACSSelection
	ok := sel != nil
	assert.Assert(t, ok)
	assert.Check(t, is.Equal(ACSSelectedByDefaultIsDefaultTrue, sel.Basis))
	assert.Check(t, is.Equal(acsselPostURL, sel.Endpoint.Location))
	assert.Check(t, sel.Endpoint == req.ACSEndpoint)
	assert.Check(t, is.Equal(test.SP.MetadataURL.String(), sel.EntityID))
}

// A request whose chosen endpoint cannot be sent with is answered with an
// UnsupportedBinding error Response sent to the default endpoint; the
// explanation then names that default endpoint, not the one the request
// named.
func TestIDPACSSelectionExplainsUnsupportedBindingDestination(t *testing.T) {
	test, _ := acsselNewTest(t,
		IndexedEndpoint{Binding: HTTPArtifactBinding, Location: acsselURL, Index: 0},
		IndexedEndpoint{Binding: HTTPPostBinding, Location: acsselPostURL, Index: 1},
	)
	req, err := NewIdpAuthnRequest(&test.IDP, acsselRequest(t, test, acsselURL, HTTPArtifactBinding, nil))
	assert.NilError(t, err)
	assert.NilError(t, req.Validate())

	// The explanation of the request as validated names the endpoint the
	// request named, which is where a Response to it would go.
	before := req.ACSSelection
	assert.Assert(t, before != nil)
	assert.Check(t, is.Equal(acsselURL, before.Endpoint.Location))
	assert.Check(t, is.Equal(HTTPArtifactBinding, before.Endpoint.Binding))

	// The error Response is sent to the default sendable endpoint instead,
	// and the explanation then names that endpoint.
	statusErr := req.unsupportedBindingStatusError()
	assert.Assert(t, statusErr != nil)
	after := req.ACSSelection
	assert.Assert(t, after != nil)
	assert.Check(t, after.Endpoint == req.ACSEndpoint, "the explanation and ACSEndpoint diverge")
	assert.Check(t, is.Equal(acsselPostURL, after.Endpoint.Location))
	assert.Check(t, is.Equal(HTTPPostBinding, after.Endpoint.Binding))
	assert.Check(t, is.Equal(ACSSelectedByDefaultNotFalse, after.Basis))
}

// The error Response sent for an unsupported binding goes to the endpoint
// the explanation names; ServeSSO, with the default ResponseWriter, posts
// there.
func TestIDPACSSelectionUnsupportedBindingPostsToExplainedEndpoint(t *testing.T) {
	test, sessionAsked := acsselNewTest(t,
		IndexedEndpoint{Binding: HTTPArtifactBinding, Location: acsselURL, Index: 0},
		IndexedEndpoint{Binding: HTTPPostBinding, Location: acsselPostURL, Index: 1},
	)
	w := httptest.NewRecorder()
	test.IDP.ServeSSO(w, acsselRequest(t, test, acsselURL, HTTPArtifactBinding, nil))
	acsselCheckUnsupportedBinding(t, w, *sessionAsked, acsselPostURL)
}

// A request with no usable ACS has no explanation, as it has no endpoint.
func TestIDPACSSelectionExplainsNothingWhenNoEndpoint(t *testing.T) {
	req := IdpAuthnRequest{ServiceProviderMetadata: acsselExplainMetadata([]IndexedEndpoint{
		{Binding: HTTPArtifactBinding, Location: acsselURL, Index: 0},
	})}
	err := req.getACSEndpoint()
	assert.Check(t, errors.Is(err, os.ErrNotExist))
	assert.Check(t, req.ACSSelection == nil)
	assert.Check(t, req.ACSEndpoint == nil)
}

// SetACSSelection records the endpoint on the request and its explanation,
// for a package that chooses the endpoint itself, and keeps the request's
// own fields in the explanation.
func TestIDPACSSelectionSetACSSelection(t *testing.T) {
	md := acsselExplainMetadata([]IndexedEndpoint{
		{Binding: HTTPArtifactBinding, Location: acsselURL, Index: 3},
	})
	req := IdpAuthnRequest{
		Request: AuthnRequest{
			AssertionConsumerServiceURL: acsselURL,
			ProtocolBinding:             HTTPArtifactBinding,
		},
		ServiceProviderMetadata: md,
	}
	ep := &md.SPSSODescriptors[0].AssertionConsumerServices[0]
	req.SetACSSelection(0, &md.SPSSODescriptors[0], ep, ACSSelectedByURL)

	assert.Check(t, req.ACSEndpoint == ep)
	assert.Check(t, req.SPSSODescriptor == &md.SPSSODescriptors[0])
	sel := req.ACSSelection
	ok := sel != nil
	assert.Assert(t, ok)
	assert.Check(t, sel.Endpoint == ep)
	assert.Check(t, is.Equal(acsselURL, sel.RequestURL))
	assert.Check(t, is.Equal(HTTPArtifactBinding, sel.RequestProtocolBinding))
	assert.Check(t, is.Equal(ACSSelectedByURL, sel.Basis))
	assert.Check(t, is.Equal(md.EntityID, sel.EntityID))

	// A nil endpoint is refused, so the explanation cannot name one while
	// the request uses none.
	before := req.ACSSelection
	req.SetACSSelection(0, nil, nil, ACSSelectedByURL)
	after := req.ACSSelection
	assert.Assert(t, before != nil)
	assert.Assert(t, after != nil)
	assert.Check(t, is.DeepEqual(before, after))
	assert.Check(t, req.ACSEndpoint == ep)
}

// The String of a basis is a readable phrase, and an unknown one is
// rendered as written.
func TestIDPACSSelectionBasisString(t *testing.T) {
	for _, b := range []ACSSelectionBasis{
		ACSSelectedByIndex, ACSSelectedByURL,
		ACSSelectedByDefaultIsDefaultTrue, ACSSelectedByDefaultNotFalse, ACSSelectedByDefaultFirst,
	} {
		assert.Check(t, b.String() != "")
		assert.Check(t, b.String() != string(b) || b == ACSSelectedByDefaultFirst)
	}
	assert.Check(t, is.Equal("custom", ACSSelectionBasis("custom").String()))
}

package samlidp_test

import (
	"context"
	"testing"

	"github.com/crewjam/saml"
	"github.com/crewjam/saml/x/samlsp"
)

// Tests for the explanation, on samlidp.AuthnRequest, of which assertion
// consumer service the Response goes to and why. It must name the endpoint
// the Response is sent to, even when a custom binding or the default rule
// changes the choice.

func TestACSSelectionOfAuthnRequestByURL(t *testing.T) {
	p := newPair(t, nil, nil)
	msg, req, err := p.parse(t)
	if err != nil {
		t.Fatal(err)
	}
	_ = msg
	sel := req.ACSSelection
	if sel == nil {
		t.Fatal("no ACSSelection")
	}
	if sel.Location != req.ACSURL || sel.Binding != req.ACSBinding {
		t.Fatalf("explanation names %s %s, the request uses %s %s", sel.Binding, sel.Location, req.ACSBinding, req.ACSURL)
	}
	if sel.Basis != string(saml.ACSSelectedByURL) {
		t.Fatalf("basis = %q, want %q", sel.Basis, saml.ACSSelectedByURL)
	}
	if sel.EntityID != req.ServiceProvider {
		t.Fatalf("entity ID = %q, want %q", sel.EntityID, req.ServiceProvider)
	}
}

// The explanation names the endpoint the Response is actually sent to: the
// same destination the Message carries.
func TestACSSelectionMatchesResponseDestination(t *testing.T) {
	p := newPair(t, nil, nil)
	_, req, err := p.parse(t)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := p.idp.Response(context.Background(), req, testSubject)
	if err != nil {
		t.Fatal(err)
	}
	if req.ACSSelection == nil {
		t.Fatal("no ACSSelection")
	}
	if resp.Destination != req.ACSSelection.Location {
		t.Fatalf("Response Destination %q, explanation %q", resp.Destination, req.ACSSelection.Location)
	}
}

// With an HTTP-Artifact ACS the IdP posts to instead, the explanation names
// the endpoint a Response goes to, not the one it does not.
func TestACSSelectionExplainsChosenDefault(t *testing.T) {
	p := newPairWithMetadata(t, nil, nil, func(md *saml.EntityDescriptor) {
		// A single HTTP-POST ACS marked default, listed after another.
		d := &md.SPSSODescriptors[0]
		post := saml.IndexedEndpoint{Binding: saml.HTTPPostBinding, Location: d.AssertionConsumerServices[0].Location, Index: 0}
		second := saml.IndexedEndpoint{Binding: saml.HTTPPostBinding, Location: "https://sp.example.com/acs-default", Index: 1}
		tr := true
		second.IsDefault = &tr
		d.AssertionConsumerServices = []saml.IndexedEndpoint{post, second}
	})
	ctx := context.Background()
	msg, err := p.sp.AuthnRequest(ctx, "rs", samlsp.WithAuthnRequest(func(r *saml.AuthnRequest) error {
		r.AssertionConsumerServiceURL = ""
		r.AssertionConsumerServiceIndex = ""
		return nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	req, err := p.idp.ParseAuthnRequest(ctx, browserRequest(t, msg))
	if err != nil {
		t.Fatal(err)
	}
	sel := req.ACSSelection
	if sel == nil {
		t.Fatal("no ACSSelection")
	}
	if sel.Location != "https://sp.example.com/acs-default" || req.ACSURL != sel.Location {
		t.Fatalf("explanation %q, request %q", sel.Location, req.ACSURL)
	}
	if sel.Basis != string(saml.ACSSelectedByDefaultIsDefaultTrue) {
		t.Fatalf("basis = %q", sel.Basis)
	}
}

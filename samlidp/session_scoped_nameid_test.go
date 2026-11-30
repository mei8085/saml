package samlidp

import (
	"net/http/httptest"
	"testing"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"

	"github.com/crewjam/saml"
)

// scopedAuthnRequest returns an IdpAuthnRequest for the test service
// provider, the way ServeSSO builds one after validating its metadata.
func scopedAuthnRequest(s *Server) *saml.IdpAuthnRequest {
	return &saml.IdpAuthnRequest{
		IDP:                     &s.IDP,
		ServiceProviderMetadata: s.serviceProviders["https://sp.example.com/saml2/metadata"],
	}
}

// A login for a persistent or transient NameID is qualified by the IdP's
// and the service provider's entity IDs, so the session can be scoped to the
// service provider the NameID was issued for. samlidp itself issues an
// emailAddress NameID, which defines no qualifiers, so its sessions stay
// unscoped and keep the original value-only logout matching.
func TestGetSessionRecordsNameIDQualifiers(t *testing.T) {
	s := covNewServer(t, &MemoryStore{})
	s.serviceProviders["https://sp.example.com/saml2/metadata"] = &saml.EntityDescriptor{
		EntityID: "https://sp.example.com/saml2/metadata",
	}
	covPutUser(t, s)

	r := covLoginRequest("user=alice&password=hunter2")
	assert.NilError(t, r.ParseForm())
	session := s.GetSession(httptest.NewRecorder(), r, scopedAuthnRequest(s))
	assert.Assert(t, session != nil)
	assert.Check(t, is.Equal(string(saml.EmailAddressNameIDFormat), session.NameIDFormat))
	assert.Check(t, is.Equal("", session.NameQualifier))
	assert.Check(t, is.Equal("", session.SPNameQualifier))

	// The qualifiers a persistent NameID would carry, which a SessionProvider
	// that issues pairwise identifiers records on the session (see
	// IdpAuthnRequest.NameIDQualifiers).
	nameQualifier, spNameQualifier := scopedAuthnRequest(s).NameIDQualifiers(string(saml.PersistentNameIDFormat))
	assert.Check(t, is.Equal(s.IDP.MetadataURL.String(), nameQualifier))
	assert.Check(t, is.Equal("https://sp.example.com/saml2/metadata", spNameQualifier))
}

// NameIDQualifiers returns nothing for a format that does not define
// qualifiers. A qualifying format still yields the IdP entity ID without
// service provider metadata.
func TestNameIDQualifiersUndefined(t *testing.T) {
	s := covNewServer(t, &MemoryStore{})

	for _, format := range []saml.NameIDFormat{
		saml.EmailAddressNameIDFormat,
		saml.UnspecifiedNameIDFormat,
	} {
		nameQualifier, spNameQualifier := scopedAuthnRequest(s).NameIDQualifiers(string(format))
		assert.Check(t, is.Equal("", nameQualifier), format)
		assert.Check(t, is.Equal("", spNameQualifier), format)
	}

	req := &saml.IdpAuthnRequest{IDP: &s.IDP}
	nameQualifier, spNameQualifier := req.NameIDQualifiers(string(saml.TransientNameIDFormat))
	assert.Check(t, is.Equal(s.IDP.MetadataURL.String(), nameQualifier))
	assert.Check(t, is.Equal("", spNameQualifier))
}

// A login for a user with no email address yields no NameID, so the session
// records no qualifiers and stays unscoped.
func TestGetSessionWithoutNameIDStaysUnscoped(t *testing.T) {
	s := covNewServer(t, &MemoryStore{})
	w := covServe(s, "PUT", "/users/alice", `{"password": "hunter2"}`)
	assert.Assert(t, is.Equal(204, w.Code))

	r := covLoginRequest("user=alice&password=hunter2")
	assert.NilError(t, r.ParseForm())
	session := s.GetSession(httptest.NewRecorder(), r, scopedAuthnRequest(s))
	assert.Assert(t, session != nil)
	assert.Check(t, is.Equal("", session.NameID))
	assert.Check(t, is.Equal("", session.NameQualifier))
	assert.Check(t, is.Equal("", session.SPNameQualifier))
}

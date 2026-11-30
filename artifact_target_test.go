package saml

import (
	"crypto/sha1" //nolint:gosec // G505: the artifact SourceID is a SHA-1 hash
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/beevik/etree"
	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

// artifactTargetSetup builds a service provider whose IdP metadata carries
// several indexed SOAP ArtifactResolutionServices, plus a non-SOAP endpoint
// that must never be selected.
func artifactTargetSetup(t *testing.T) *spcovEnv {
	t.Helper()
	e := spcovSetup(t)
	idp := &e.sp.IDPMetadata.IDPSSODescriptors[0]
	idp.ArtifactResolutionServices = []Endpoint{
		{Binding: SOAPBinding, Location: "https://idp.example.com/ars/default"},
	}
	idp.SSODescriptor.ArtifactResolutionServices = []IndexedEndpoint{
		{Binding: HTTPPostBinding, Location: "https://idp.example.com/ars/post", Index: 7},
		{Binding: SOAPBinding, Location: "https://idp.example.com/ars/0", Index: 0},
		{Binding: SOAPBinding, Location: "https://idp.example.com/ars/7", Index: 7},
	}
	return e
}

// A type 0x0004 artifact of the current IdP whose EndpointIndex names a SOAP
// ArtifactResolutionService determines the target: the reason is the
// artifact itself and CompatibleFallback is false.
func TestArtifactResolutionTargetIndexedEndpoint(t *testing.T) {
	e := artifactTargetSetup(t)

	cases := []struct {
		name     string
		index    uint16
		location string
	}{
		{"index 7", 7, "https://idp.example.com/ars/7"},
		{"index 0", 0, "https://idp.example.com/ars/0"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			artifact := artifactdecMake(c.index, artifactdecIDPSourceID(), 0x11)
			target, err := e.sp.ArtifactResolutionTarget(artifact)
			assert.NilError(t, err)
			assert.Check(t, is.Equal(spcovIDPEntityID, target.IdentityProviderEntityID))
			assert.Check(t, target.IdentityProvider == e.sp.IDPMetadata)
			assert.Check(t, is.Equal(SOAPBinding, target.Endpoint.Binding))
			assert.Check(t, is.Equal(c.location, target.Endpoint.Location))
			assert.Check(t, is.Equal(ArtifactResolutionReasonArtifact, target.Reason))
			assert.Check(t, !target.CompatibleFallback)
		})
	}
}

// A type 0x0004 artifact of the IdP whose EndpointIndex names no SOAP
// endpoint still attributes the artifact to the IdP through its SourceID;
// the first SOAP endpoint is a compatibility fallback, reported as such, in
// both strict and lenient mode.
func TestArtifactResolutionTargetIndexNotFoundFallback(t *testing.T) {
	e := artifactTargetSetup(t)
	artifact := artifactdecMake(99, artifactdecIDPSourceID(), 0x12)

	for _, c := range []struct {
		name   string
		strict bool
	}{
		{"lenient", false},
		{"strict", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			sp := *e.sp
			sp.RequireStandardArtifacts = c.strict
			target, err := sp.ArtifactResolutionTarget(artifact)
			assert.NilError(t, err)
			assert.Check(t, is.Equal("https://idp.example.com/ars/default", target.Endpoint.Location))
			assert.Check(t, is.Equal(ArtifactResolutionReasonIndexNotFound, target.Reason))
			assert.Check(t, target.CompatibleFallback)
			assert.Check(t, is.Equal(spcovIDPEntityID, target.IdentityProviderEntityID))
		})
	}
}

// A non-standard SAMLart carries no SourceID or EndpointIndex: lenient mode
// sends it to the first SOAP endpoint as a compatibility fallback, strict
// mode refuses it.
func TestArtifactResolutionTargetNonStandard(t *testing.T) {
	e := artifactTargetSetup(t)

	target, err := e.sp.ArtifactResolutionTarget("the-artifact")
	assert.NilError(t, err)
	assert.Check(t, is.Equal("https://idp.example.com/ars/default", target.Endpoint.Location))
	assert.Check(t, is.Equal(ArtifactResolutionReasonNonStandard, target.Reason))
	assert.Check(t, target.CompatibleFallback)

	strict := *e.sp
	strict.RequireStandardArtifacts = true
	_, err = strict.ArtifactResolutionTarget("the-artifact")
	assert.Check(t, errors.Is(err, ErrMalformedMessage))
}

// A type 0x0004 artifact whose SourceID is another entity's cannot be
// attributed to the trusted IdP: lenient mode falls back, honestly marked,
// strict mode refuses with ErrIssuerMismatch.
func TestArtifactResolutionTargetSourceIDMismatch(t *testing.T) {
	e := artifactTargetSetup(t)
	otherSource := sha1.Sum([]byte("https://other-idp.example.com/metadata")) //nolint:gosec // G401: SourceID
	artifact := artifactdecMake(7, otherSource, 0x13)

	target, err := e.sp.ArtifactResolutionTarget(artifact)
	assert.NilError(t, err)
	assert.Check(t, is.Equal("https://idp.example.com/ars/default", target.Endpoint.Location))
	assert.Check(t, is.Equal(ArtifactResolutionReasonSourceIDMismatch, target.Reason))
	assert.Check(t, target.CompatibleFallback)

	strict := *e.sp
	strict.RequireStandardArtifacts = true
	_, err = strict.ArtifactResolutionTarget(artifact)
	assert.Check(t, errors.Is(err, ErrIssuerMismatch))
}

// Refusal conditions that apply whatever RequireStandardArtifacts says, and
// the missing-metadata case.
func TestArtifactResolutionTargetRefusals(t *testing.T) {
	e := artifactTargetSetup(t)

	t.Run("oversized artifact", func(t *testing.T) {
		tooLong := make([]byte, maxArtifactLength+1)
		for i := range tooLong {
			tooLong[i] = 'A'
		}
		_, err := e.sp.ArtifactResolutionTarget(string(tooLong))
		assert.Check(t, errors.Is(err, ErrMalformedMessage))
		strict := *e.sp
		strict.RequireStandardArtifacts = true
		_, err = strict.ArtifactResolutionTarget(string(tooLong))
		assert.Check(t, errors.Is(err, ErrMalformedMessage))
	})

	t.Run("non-printable artifact", func(t *testing.T) {
		_, err := e.sp.ArtifactResolutionTarget("artifact\n")
		assert.Check(t, errors.Is(err, ErrMalformedMessage))
	})

	t.Run("unsupported type code", func(t *testing.T) {
		// A 44-byte artifact whose TypeCode is 0x0002 instead of 0x0004.
		raw := append([]byte{0x00, 0x02, 0x00, 0x00}, make([]byte, 40)...)
		artifact := base64.StdEncoding.EncodeToString(raw)

		// In lenient mode it is treated like any non-standard artifact and
		// sent to the first SOAP endpoint; strict mode refuses it.
		target, err := e.sp.ArtifactResolutionTarget(artifact)
		assert.NilError(t, err)
		assert.Check(t, is.Equal(ArtifactResolutionReasonNonStandard, target.Reason))
		assert.Check(t, target.CompatibleFallback)

		strict := *e.sp
		strict.RequireStandardArtifacts = true
		_, err = strict.ArtifactResolutionTarget(artifact)
		assert.Check(t, errors.Is(err, ErrUnsupported))
	})

	t.Run("no IdP metadata", func(t *testing.T) {
		sp := *e.sp
		sp.IDPMetadata = nil
		_, err := sp.ArtifactResolutionTarget("the-artifact")
		assert.Check(t, errors.Is(err, ErrMissingElement))
	})

	t.Run("IdP metadata without entityID", func(t *testing.T) {
		sp := *e.sp
		md := *sp.IDPMetadata
		md.EntityID = ""
		sp.IDPMetadata = &md
		_, err := sp.ArtifactResolutionTarget(artifactdecMake(0, artifactdecIDPSourceID(), 0x15))
		assert.Check(t, errors.Is(err, ErrMissingElement))
	})

	t.Run("no SOAP ArtifactResolutionService", func(t *testing.T) {
		sp := *e.sp
		md := *sp.IDPMetadata
		md.IDPSSODescriptors = append([]IDPSSODescriptor(nil), md.IDPSSODescriptors...)
		md.IDPSSODescriptors[0].ArtifactResolutionServices = nil
		md.IDPSSODescriptors[0].SSODescriptor.ArtifactResolutionServices = nil
		sp.IDPMetadata = &md
		_, err := sp.ArtifactResolutionTarget("the-artifact")
		assert.Check(t, errors.Is(err, ErrMissingElement))
	})
}

// The SourceID and EndpointIndex of a standard artifact are interpreted
// against the current metadata: replacing the metadata changes a later
// resolution's target, nothing is remembered from the earlier one.
func TestArtifactResolutionTargetUsesCurrentMetadata(t *testing.T) {
	e := artifactTargetSetup(t)
	artifact := artifactdecMake(7, artifactdecIDPSourceID(), 0x16)

	target, err := e.sp.ArtifactResolutionTarget(artifact)
	assert.NilError(t, err)
	assert.Check(t, is.Equal("https://idp.example.com/ars/7", target.Endpoint.Location))
	assert.Check(t, is.Equal(ArtifactResolutionReasonArtifact, target.Reason))

	// Replace the metadata: the same artifact now resolves against the
	// replacement, which has no endpoint with index 7 and a different
	// default endpoint.
	newMetadata := spcovIDPMetadata(e.idpCert)
	newMetadata.IDPSSODescriptors[0].ArtifactResolutionServices = []Endpoint{
		{Binding: SOAPBinding, Location: "https://idp-new.example.com/ars/default"},
	}
	newMetadata.IDPSSODescriptors[0].SSODescriptor.ArtifactResolutionServices = []IndexedEndpoint{
		{Binding: SOAPBinding, Location: "https://idp-new.example.com/ars/0", Index: 0},
	}
	sp := *e.sp
	sp.IDPMetadata = newMetadata

	target, err = sp.ArtifactResolutionTarget(artifact)
	assert.NilError(t, err)
	assert.Check(t, target.IdentityProvider == newMetadata)
	assert.Check(t, is.Equal("https://idp-new.example.com/ars/default", target.Endpoint.Location))
	assert.Check(t, is.Equal(ArtifactResolutionReasonIndexNotFound, target.Reason))
	assert.Check(t, target.CompatibleFallback)
}

// The SOAP ArtifactResolve ParseResponse actually sends goes to exactly the
// endpoint the explanation names, for every kind of decision.
func TestArtifactResolutionTargetMatchesActualRequest(t *testing.T) {
	e := artifactTargetSetup(t)

	var gotPath string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		doc := etree.NewDocument()
		if _, err := doc.ReadFrom(r.Body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		resolveEl := doc.FindElement("//ArtifactResolve")
		el := e.artifactResponseEl(t, resolveEl.SelectAttrValue("ID", ""), true, nil)
		w.Header().Set("Content-Type", "text/xml")
		_, _ = w.Write(spcovSerialize(t, spcovSOAPEnvelope(el)))
	}))
	t.Cleanup(srv.Close)
	e.sp.HTTPClient = srv.Client()

	cases := []struct {
		name     string
		artifact string
		path     string
		reason   ArtifactResolutionReason
	}{
		{"indexed endpoint", artifactdecMake(7, artifactdecIDPSourceID(), 0x17), "/ars/7", ArtifactResolutionReasonArtifact},
		{"index not found", artifactdecMake(42, artifactdecIDPSourceID(), 0x18), "/ars/default", ArtifactResolutionReasonIndexNotFound},
		{"non-standard", "the-artifact", "/ars/default", ArtifactResolutionReasonNonStandard},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			target, err := e.sp.ArtifactResolutionTarget(c.artifact)
			assert.NilError(t, err)
			assert.Check(t, is.Equal(c.reason, target.Reason))

			// Point every metadata endpoint at the test server, keeping
			// the path that distinguishes them.
			for i := range e.sp.IDPMetadata.IDPSSODescriptors {
				idp := &e.sp.IDPMetadata.IDPSSODescriptors[i]
				for j := range idp.ArtifactResolutionServices {
					idp.ArtifactResolutionServices[j].Location = srv.URL + "/ars/default"
				}
				for j := range idp.SSODescriptor.ArtifactResolutionServices {
					switch idp.SSODescriptor.ArtifactResolutionServices[j].Index {
					case 7:
						idp.SSODescriptor.ArtifactResolutionServices[j].Location = srv.URL + "/ars/7"
					case 0:
						idp.SSODescriptor.ArtifactResolutionServices[j].Location = srv.URL + "/ars/0"
					}
				}
			}

			target, err = e.sp.ArtifactResolutionTarget(c.artifact)
			assert.NilError(t, err)
			_, err = e.sp.ParseResponse(spcovArtifactRequest(c.artifact), []string{spcovRequestID})
			assert.NilError(t, err)
			assert.Check(t, is.Equal(c.path, gotPath))
			assert.Check(t, is.Equal(srv.URL+c.path, target.Endpoint.Location))
		})
	}
}

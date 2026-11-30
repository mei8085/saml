package samlidp_test

// Integration tests for the trust boundary of a signed multi-entity
// metadata aggregate on the identity-provider side: the IdP reads service
// providers out of the aggregate through samlmd.Entities, and only entities
// the verified root signature actually covers may become trusted service
// providers. They exercise the public path
// saml.VerifyMetadataSignatureRejectSHA1 -> samlmd.Entities ->
// samlidp.ParseMetadata.

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/xml"
	"errors"
	"testing"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"

	"github.com/crewjam/saml"
	"github.com/crewjam/saml/x/samlidp"
)

// spEntity builds an SP EntityDescriptor with one SPSSODescriptor.
func spEntity(entityID, acs string) *saml.EntityDescriptor {
	return &saml.EntityDescriptor{
		EntityID: entityID,
		SPSSODescriptors: []saml.SPSSODescriptor{{
			AssertionConsumerServices: []saml.IndexedEndpoint{{
				Binding:  saml.HTTPPostBinding,
				Location: acs,
			}},
		}},
	}
}

// federationSigner is a key that signs test aggregates.
type federationSigner struct {
	key  *rsa.PrivateKey
	cert *x509.Certificate
}

func newFederationSigner(t *testing.T, cn string) federationSigner {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := selfSigned(cn, key)
	if err != nil {
		t.Fatal(err)
	}
	return federationSigner{key: key, cert: cert}
}

// signSPAggregate marshals and signs an EntitiesDescriptor of SPs.
func (f federationSigner) signSPAggregate(t *testing.T, entities ...*saml.EntityDescriptor) []byte {
	t.Helper()
	id := "id-aggregate"
	agg := saml.EntitiesDescriptor{ID: &id}
	for _, e := range entities {
		agg.EntityDescriptors = append(agg.EntityDescriptors, *e)
	}
	buf, err := xml.Marshal(agg)
	if err != nil {
		t.Fatal(err)
	}
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(buf); err != nil {
		t.Fatal(err)
	}
	ctx, err := dsig.NewSigningContext(f.key, [][]byte{f.cert.Raw})
	if err != nil {
		t.Fatal(err)
	}
	ctx.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	if err := ctx.SetSignatureMethod(dsig.RSASHA256SignatureMethod); err != nil {
		t.Fatal(err)
	}
	signed, err := ctx.SignEnveloped(doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	out := etree.NewDocument()
	out.SetRoot(signed)
	buf, err = out.WriteToBytes()
	if err != nil {
		t.Fatal(err)
	}
	return buf
}

// TestSignedSPAggregateEntityScope checks that an IdP reading service
// providers from a signed aggregate gets only members the root signature
// covers, selected by entity ID.
func TestSignedSPAggregateEntityScope(t *testing.T) {
	fed := newFederationSigner(t, "federation")
	first := spEntity("https://sp1.example.org/metadata", "https://sp1.example.org/acs")
	second := spEntity("https://sp2.example.org/metadata", "https://sp2.example.org/acs")
	aggregate := fed.signSPAggregate(t, first, second)

	for _, want := range []*saml.EntityDescriptor{first, second} {
		md, err := samlidp.ParseMetadata(aggregate,
			samlidp.WithMetadataSigners(fed.cert),
			samlidp.WithServiceProviderEntityID(want.EntityID))
		if err != nil {
			t.Fatalf("ParseMetadata(%s): %v", want.EntityID, err)
		}
		if md.EntityID != want.EntityID ||
			md.SPSSODescriptors[0].AssertionConsumerServices[0].Location !=
				want.SPSSODescriptors[0].AssertionConsumerServices[0].Location {
			t.Errorf("got %q, want the signed SP %q", md.EntityID, want.EntityID)
		}
	}

	// An SP that is not a member of the authenticated aggregate cannot be
	// selected from it.
	if _, err := samlidp.ParseMetadata(aggregate,
		samlidp.WithMetadataSigners(fed.cert),
		samlidp.WithServiceProviderEntityID("https://sp3.example.org/metadata")); err == nil {
		t.Error("an entityID outside the signed aggregate was accepted")
	}
}

// TestSignedSPAggregateSignerRollover checks rotation of the federation's
// signing certificate against the IdP's trust store: an aggregate is
// accepted while its signer is trusted and refused once it is not, without
// ever widening which entities are trusted.
func TestSignedSPAggregateSignerRollover(t *testing.T) {
	old := newFederationSigner(t, "old federation")
	next := newFederationSigner(t, "new federation")
	sp := spEntity("https://sp.example.org/metadata", "https://sp.example.org/acs")
	signedWithOld := old.signSPAggregate(t, sp)
	signedWithNew := next.signSPAggregate(t, sp)
	selectSP := func(data []byte, certs ...*x509.Certificate) (*saml.EntityDescriptor, error) {
		return samlidp.ParseMetadata(data,
			samlidp.WithMetadataSigners(certs...),
			samlidp.WithServiceProviderEntityID(sp.EntityID))
	}

	// Both certificates trusted during rollover.
	if md, err := selectSP(signedWithOld, old.cert, next.cert); err != nil || md.EntityID != sp.EntityID {
		t.Fatalf("old key during rollover: %v, %v", md, err)
	}
	if md, err := selectSP(signedWithNew, old.cert, next.cert); err != nil || md.EntityID != sp.EntityID {
		t.Fatalf("new key during rollover: %v, %v", md, err)
	}
	// The retired key is refused once only the new certificate is trusted.
	if _, err := selectSP(signedWithOld, next.cert); !errors.Is(err, saml.ErrInvalidSignature) {
		t.Fatalf("the retired key gave %v, want ErrInvalidSignature", err)
	}
	// The unsigned aggregate is never accepted.
	unsigned, err := xml.Marshal(spEntity("https://sp.example.org/metadata", "https://sp.example.org/acs"))
	if err != nil {
		t.Fatal(err)
	}
	wrapped := append([]byte(`<EntitiesDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata">`), unsigned...)
	wrapped = append(wrapped, []byte(`</EntitiesDescriptor>`)...)
	if _, err := selectSP(wrapped, old.cert, next.cert); !errors.Is(err, saml.ErrInvalidSignature) {
		t.Fatalf("an unsigned aggregate gave %v, want ErrInvalidSignature", err)
	}
}

// TestSignedSPAggregateTampered checks that a change to a member after
// signing breaks the root signature, so an altered SP is not registered.
func TestSignedSPAggregateTampered(t *testing.T) {
	fed := newFederationSigner(t, "federation")
	sp := spEntity("https://sp.example.org/metadata", "https://sp.example.org/acs")
	aggregate := fed.signSPAggregate(t, sp)

	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(aggregate); err != nil {
		t.Fatal(err)
	}
	acs := doc.FindElement("//AssertionConsumerService")
	if acs == nil {
		t.Fatal("the AssertionConsumerService is missing")
	}
	acs.CreateAttr("Location", "https://evil.example.org/acs")
	buf, err := doc.WriteToBytes()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := samlidp.ParseMetadata(buf,
		samlidp.WithMetadataSigners(fed.cert),
		samlidp.WithServiceProviderEntityID(sp.EntityID)); !errors.Is(err, saml.ErrInvalidSignature) {
		t.Fatalf("a tampered SP gave %v, want ErrInvalidSignature", err)
	}
}

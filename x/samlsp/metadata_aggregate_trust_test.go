package samlsp_test

// Integration tests for the trust boundary of a signed multi-entity
// metadata aggregate: once the root signature is verified, the downstream
// consumer may read only entities the signature actually covers, from this
// document and no other. They exercise the public path
// saml.VerifyMetadataSignature(RejectSHA1) -> samlmd entity selection ->
// the x/samlsp metadata functions, rather than any one function in
// isolation.

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/xml"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/jonboulle/clockwork"
	dsig "github.com/russellhaering/goxmldsig"

	"github.com/crewjam/saml"
	"github.com/crewjam/saml/x/samlsp"
)

const metadataTestNamespace = "urn:oasis:names:tc:SAML:2.0:metadata"

// idpEntity builds an IdP EntityDescriptor whose SSO location carries
// marker, so a test can tell which entity it read.
func idpEntity(entityID, marker string) *saml.EntityDescriptor {
	validUntil := time.Now().Add(24 * time.Hour)
	return &saml.EntityDescriptor{
		EntityID:   entityID,
		ValidUntil: validUntil,
		IDPSSODescriptors: []saml.IDPSSODescriptor{{
			SingleSignOnServices: []saml.Endpoint{{
				Binding:  saml.HTTPRedirectBinding,
				Location: "https://" + marker + ".example.org/sso",
			}},
		}},
	}
}

// idpSSOLocation returns the SSO location of md, failing if md has none.
func idpSSOLocation(t *testing.T, md *saml.EntityDescriptor) string {
	t.Helper()
	if md == nil || len(md.IDPSSODescriptors) != 1 || len(md.IDPSSODescriptors[0].SingleSignOnServices) != 1 {
		t.Fatalf("metadata for %v is not one IdP with one SSO service", md)
	}
	return md.IDPSSODescriptors[0].SingleSignOnServices[0].Location
}

// signerKey is a key that signs test metadata.
type signerKey struct {
	key  crypto.Signer
	cert *x509.Certificate
}

// newSignerKey mints a self-signed metadata signing certificate.
func newSignerKey(t *testing.T, cn string) signerKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return signerKey{key: key, cert: cert}
}

// signRoot returns doc with an enveloped signature, made with method, on
// its root element.
func (s signerKey) signRoot(t *testing.T, doc *etree.Document, method string) []byte {
	t.Helper()
	ctx, err := dsig.NewSigningContext(s.key, [][]byte{s.cert.Raw})
	if err != nil {
		t.Fatal(err)
	}
	ctx.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	if err := ctx.SetSignatureMethod(method); err != nil {
		t.Fatal(err)
	}
	signed, err := ctx.SignEnveloped(doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	out := etree.NewDocument()
	out.SetRoot(signed)
	buf, err := out.WriteToBytes()
	if err != nil {
		t.Fatal(err)
	}
	return buf
}

// signAggregateBytes marshals and signs an EntitiesDescriptor of entities.
func signAggregateBytes(t *testing.T, s signerKey, method string, entities ...*saml.EntityDescriptor) []byte {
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
	return s.signRoot(t, doc, method)
}

// signEntityBytes marshals and signs a single EntityDescriptor.
func signEntityBytes(t *testing.T, s signerKey, entity *saml.EntityDescriptor) []byte {
	t.Helper()
	buf, err := xml.Marshal(entity)
	if err != nil {
		t.Fatal(err)
	}
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(buf); err != nil {
		t.Fatal(err)
	}
	return s.signRoot(t, doc, dsig.RSASHA256SignatureMethod)
}

// parseDoc reads data, failing the test on bad XML.
func parseDoc(t *testing.T, data []byte) *etree.Document {
	t.Helper()
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(data); err != nil {
		t.Fatal(err)
	}
	return doc
}

// writeDoc serializes doc.
func writeDoc(t *testing.T, doc *etree.Document) []byte {
	t.Helper()
	buf, err := doc.WriteToBytes()
	if err != nil {
		t.Fatal(err)
	}
	return buf
}

// TestSignedAggregateEntityScope checks the basic contract the task turns
// on: a verified aggregate yields each member it actually carries, through
// both the entity-ID selector and the whole-entity API, and never an entity
// outside the authenticated document.
func TestSignedAggregateEntityScope(t *testing.T) {
	federation := newSignerKey(t, "federation")
	first := idpEntity("https://idp1.example.org/metadata", "idp1")
	second := idpEntity("https://idp2.example.org/metadata", "idp2")
	third := idpEntity("https://idp3.example.org/metadata", "idp3")
	aggregate := signAggregateBytes(t, federation, dsig.RSASHA256SignatureMethod, first, second, third)
	trusted := []*x509.Certificate{federation.cert}

	// The root signature verifies, and what comes back is exactly the
	// signed content with the Signature removed.
	covered, err := saml.VerifyMetadataSignature(aggregate, trusted)
	if err != nil {
		t.Fatalf("VerifyMetadataSignature: %v", err)
	}
	if strings.Contains(string(covered), "Signature") {
		t.Error("the verified bytes still carry the Signature element")
	}
	var parsed saml.EntitiesDescriptor
	if err := xml.Unmarshal(covered, &parsed); err != nil {
		t.Fatal(err)
	}
	if len(parsed.EntityDescriptors) != 3 {
		t.Fatalf("the verified aggregate holds %d entities, want 3", len(parsed.EntityDescriptors))
	}

	// The downstream selector reads any member, and only members.
	for _, want := range []*saml.EntityDescriptor{first, second, third} {
		md, err := samlsp.ParseMetadata(aggregate,
			samlsp.WithMetadataSigners(trusted...),
			samlsp.WithIdentityProviderEntityID(want.EntityID))
		if err != nil {
			t.Fatalf("ParseMetadata(%s): %v", want.EntityID, err)
		}
		if md.EntityID != want.EntityID || idpSSOLocation(t, md) != want.IDPSSODescriptors[0].SingleSignOnServices[0].Location {
			t.Errorf("got %q at %s, want %q", md.EntityID, idpSSOLocation(t, md), want.EntityID)
		}
	}

	// A neighbour that is not in the authenticated document cannot be
	// selected, even though the signer is trusted and its signature is good.
	if _, err := samlsp.ParseMetadata(aggregate,
		samlsp.WithMetadataSigners(trusted...),
		samlsp.WithIdentityProviderEntityID("https://idp4.example.org/metadata")); err == nil {
		t.Error("an entityID outside the signed aggregate was accepted")
	}
}

// TestMetadataSignerCertificateRollover checks certificate rotation of the
// federation's metadata signing key. While both certificates are trusted,
// aggregates signed by the old or the new key are accepted; once the old
// certificate leaves the trust store, an aggregate still signed with it is
// refused. Whatever is accepted is the entity of this document.
func TestMetadataSignerCertificateRollover(t *testing.T) {
	old := newSignerKey(t, "old federation key")
	next := newSignerKey(t, "new federation key")
	entity := idpEntity("https://idp.example.org/metadata", "idp")

	signedWithOld := signAggregateBytes(t, old, dsig.RSASHA256SignatureMethod, entity)
	signedWithNew := signAggregateBytes(t, next, dsig.RSASHA256SignatureMethod, entity)
	opts := func(certs ...*x509.Certificate) []samlsp.MetadataOption {
		return []samlsp.MetadataOption{
			samlsp.WithMetadataSigners(certs...),
			samlsp.WithIdentityProviderEntityID(entity.EntityID),
		}
	}

	// Before the rollover, only the old certificate is trusted.
	if _, err := samlsp.ParseMetadata(signedWithOld, opts(old.cert)...); err != nil {
		t.Fatalf("the current key was refused: %v", err)
	}
	if _, err := samlsp.ParseMetadata(signedWithNew, opts(old.cert)...); err == nil {
		t.Error("the not-yet-trusted new key was accepted")
	}

	// During the rollover both certificates are trusted: either signature
	// authenticates the same signed entity.
	for name, data := range map[string][]byte{"old key": signedWithOld, "new key": signedWithNew} {
		md, err := samlsp.ParseMetadata(data, opts(old.cert, next.cert)...)
		if err != nil {
			t.Fatalf("%s during rollover: %v", name, err)
		}
		if md.EntityID != entity.EntityID || idpSSOLocation(t, md) != idpSSOLocation(t, entity) {
			t.Errorf("%s returned %q, want the signed entity %q", name, md.EntityID, entity.EntityID)
		}
	}

	// After the rollover only the new certificate remains trusted.
	if _, err := samlsp.ParseMetadata(signedWithNew, opts(next.cert)...); err != nil {
		t.Fatalf("the new key was refused after rollover: %v", err)
	}
	if _, err := samlsp.ParseMetadata(signedWithOld, opts(next.cert)...); !errors.Is(err, saml.ErrInvalidSignature) {
		t.Fatalf("the retired key gave %v, want saml.ErrInvalidSignature", err)
	}

	// Nothing about the rollover widens the scope: a different entityID is
	// still not resolvable from an aggregate that does not contain it.
	if _, err := samlsp.ParseMetadata(signedWithNew,
		samlsp.WithMetadataSigners(next.cert),
		samlsp.WithIdentityProviderEntityID("https://evil.example.org/metadata")); err == nil {
		t.Error("an entityID outside the signed aggregate was accepted after rollover")
	}
}

// TestAggregateSignatureDoesNotAuthenticateMemberSignatures checks that the
// two signature levels keep separate trust boundaries. Only the signature on
// the root element is checked; a signature a member carries inside is
// covered content, not a second way in.
func TestAggregateSignatureDoesNotAuthenticateMemberSignatures(t *testing.T) {
	federation := newSignerKey(t, "federation")
	member := newSignerKey(t, "member")
	entity := idpEntity("https://idp.example.org/metadata", "idp")
	selectEntity := func(data []byte, certs ...*x509.Certificate) (*saml.EntityDescriptor, error) {
		return samlsp.ParseMetadata(data,
			samlsp.WithMetadataSigners(certs...),
			samlsp.WithIdentityProviderEntityID(entity.EntityID))
	}

	// A member-signed EntityDescriptor placed inside an unsigned aggregate
	// is not signed metadata: only a root signature counts, so trusting the
	// member's own certificate does not help.
	signedMember := signEntityBytes(t, member, entity)
	wrapped := "<EntitiesDescriptor xmlns=\"" + metadataTestNamespace + "\">" + string(signedMember) + "</EntitiesDescriptor>"
	if _, err := saml.VerifyMetadataSignature([]byte(wrapped), []*x509.Certificate{member.cert, federation.cert}); !errors.Is(err, saml.ErrInvalidSignature) {
		t.Fatalf("a member signature on the inside gave %v, want ErrInvalidSignature", err)
	}

	// The same member signed on the inside, now wrapped in an aggregate the
	// federation signs on the root. The verifier authenticates the document
	// against the federation certificate: the member's signature is carried
	// as bytes the root signature covers, and its certificate is never a
	// valid signer of the aggregate.
	doc := parseDoc(t, signedMember)
	agg := etree.NewDocument()
	root := agg.CreateElement("md:EntitiesDescriptor")
	root.CreateAttr("xmlns:md", metadataTestNamespace)
	root.CreateAttr("ID", "id-aggregate")
	root.AddChild(doc.Root())
	both := federation.signRoot(t, agg, dsig.RSASHA256SignatureMethod)

	// Trusting only the member certificate cannot authenticate the
	// federation-signed aggregate, whichever signature the verifier reads.
	if _, err := selectEntity(both, member.cert); !errors.Is(err, saml.ErrInvalidSignature) {
		t.Fatalf("the member certificate authenticated the aggregate: %v", err)
	}

	// A document that is byte-identical except for the federation signature
	// must fail: remove the root signature, leaving the member's alone. The
	// inner signature is not a root signature, so the aggregate is unsigned.
	onlyMember := parseDoc(t, both)
	if rootSig := onlyMember.Root().SelectElement("Signature"); rootSig != nil {
		onlyMember.Root().RemoveChild(rootSig)
	}
	if _, err := saml.VerifyMetadataSignature(writeDoc(t, onlyMember),
		[]*x509.Certificate{federation.cert, member.cert}); !errors.Is(err, saml.ErrInvalidSignature) {
		t.Fatalf("an aggregate whose only signature is a member's gave %v, want ErrInvalidSignature", err)
	}

	// The federation's root signature on an aggregate of the (unsigned)
	// member is what authenticates it: the member's certificate is never a
	// valid document signer, the federation's is.
	rootSigned := signAggregateBytes(t, federation, dsig.RSASHA256SignatureMethod, entity)
	if md, err := selectEntity(rootSigned, federation.cert); err != nil || md.EntityID != entity.EntityID {
		t.Fatalf("the federation-signed aggregate gave %v, %v; want %q", md, err, entity.EntityID)
	}
	if _, err := selectEntity(rootSigned, member.cert); !errors.Is(err, saml.ErrInvalidSignature) {
		t.Fatalf("the member certificate authenticated the aggregate: %v", err)
	}
}

// TestSignaturePolicyChangesDoNotWidenTrust checks that changing what is
// signed, or with which algorithm, never brings an unprotected namespace or
// a neighbouring entity into the trusted result, while metadata signed in a
// supported way still verifies.
func TestSignaturePolicyChangesDoNotWidenTrust(t *testing.T) {
	federation := newSignerKey(t, "federation")
	other := newSignerKey(t, "untrusted")
	trusted := []*x509.Certificate{federation.cert}
	entity := idpEntity("https://idp.example.org/metadata", "idp")
	neighbour := idpEntity("https://neighbour.example.org/metadata", "neighbour")
	aggregate := signAggregateBytes(t, federation, dsig.RSASHA256SignatureMethod, entity, neighbour)

	t.Run("signed aggregate still verifies", func(t *testing.T) {
		md, err := samlsp.ParseMetadata(aggregate,
			samlsp.WithMetadataSigners(trusted...),
			samlsp.WithIdentityProviderEntityID(entity.EntityID))
		if err != nil {
			t.Fatalf("a properly signed aggregate was refused: %v", err)
		}
		if md.EntityID != entity.EntityID {
			t.Errorf("got %q, want %q", md.EntityID, entity.EntityID)
		}
	})

	t.Run("unsigned aggregate is refused", func(t *testing.T) {
		doc := parseDoc(t, aggregate)
		if sig := doc.Root().SelectElement("Signature"); sig != nil {
			doc.Root().RemoveChild(sig)
		}
		if _, err := saml.VerifyMetadataSignature(writeDoc(t, doc), trusted); !errors.Is(err, saml.ErrInvalidSignature) {
			t.Fatalf("unsigned metadata gave %v, want ErrInvalidSignature", err)
		}
	})

	t.Run("a member added after signing is rejected", func(t *testing.T) {
		doc := parseDoc(t, aggregate)
		intruder, err := xml.Marshal(idpEntity("https://intruder.example.org/metadata", "intruder"))
		if err != nil {
			t.Fatal(err)
		}
		extra := parseDoc(t, intruder)
		doc.Root().AddChild(extra.Root())
		if _, err := saml.VerifyMetadataSignature(writeDoc(t, doc), trusted); !errors.Is(err, saml.ErrInvalidSignature) {
			t.Fatalf("an added neighbour gave %v, want ErrInvalidSignature", err)
		}
	})

	t.Run("a member changed after signing is rejected", func(t *testing.T) {
		doc := parseDoc(t, aggregate)
		target := doc.FindElement("//EntityDescriptor[@entityID='" + entity.EntityID + "']")
		if target == nil {
			t.Fatal("the signed entity is missing")
		}
		loc := target.FindElement(".//SingleSignOnService")
		if loc == nil {
			t.Fatal("the SSO service is missing")
		}
		loc.CreateAttr("Location", "https://evil.example.org/sso")
		if _, err := saml.VerifyMetadataSignature(writeDoc(t, doc), trusted); !errors.Is(err, saml.ErrInvalidSignature) {
			t.Fatalf("a changed member gave %v, want ErrInvalidSignature", err)
		}
	})

	t.Run("an element in another namespace added after signing is not trusted content", func(t *testing.T) {
		doc := parseDoc(t, aggregate)
		ext := doc.Root().CreateElement("ext:Extension")
		ext.CreateAttr("xmlns:ext", "urn:example:unprotected")
		ext.CreateAttr("entityID", "https://evil.example.org/metadata")
		// Exclusive canonicalization leaves the unused declaration out of
		// the digest, so this may still verify: either way, the foreign
		// namespace must never surface as a selectable entity.
		md, err := samlsp.ParseMetadata(writeDoc(t, doc),
			samlsp.WithMetadataSigners(trusted...),
			samlsp.WithIdentityProviderEntityID(entity.EntityID))
		if err != nil && !errors.Is(err, saml.ErrInvalidSignature) {
			t.Fatalf("unexpected error: %v", err)
		}
		if md != nil && md.EntityID == "https://evil.example.org/metadata" {
			t.Error("an element in a foreign namespace was read as the entity")
		}
		if _, err := samlsp.ParseMetadata(writeDoc(t, doc),
			samlsp.WithMetadataSigners(trusted...),
			samlsp.WithIdentityProviderEntityID("https://evil.example.org/metadata")); err == nil {
			t.Error("the foreign-namespace element was selectable as an entity")
		}
	})

	t.Run("SHA-1 signatures are refused by the strict policy and accepted by the default", func(t *testing.T) {
		sha1 := signAggregateBytes(t, federation, dsig.RSASHA1SignatureMethod, entity)
		if !strings.Contains(string(sha1), dsig.RSASHA1SignatureMethod) {
			t.Fatal("the test did not sign with SHA-1")
		}
		if _, err := samlsp.ParseMetadata(sha1,
			samlsp.WithMetadataSigners(trusted...),
			samlsp.WithIdentityProviderEntityID(entity.EntityID)); !errors.Is(err, saml.ErrUnsupported) {
			t.Fatalf("strict policy gave %v, want ErrUnsupported", err)
		}
		// The non-strict verifier still accepts a valid SHA-1 signature,
		// and the downstream selector returns only the covered entity.
		covered, err := saml.VerifyMetadataSignature(sha1, trusted)
		if err != nil {
			t.Fatalf("VerifyMetadataSignature refused SHA-1: %v", err)
		}
		md, err := samlsp.ParseMetadata(covered,
			samlsp.WithIdentityProviderEntityID(entity.EntityID))
		if err != nil {
			t.Fatal(err)
		}
		if md.EntityID != entity.EntityID {
			t.Errorf("got %q, want %q", md.EntityID, entity.EntityID)
		}
	})

	t.Run("an untrusted signer does not widen trust either", func(t *testing.T) {
		if _, err := saml.VerifyMetadataSignature(aggregate, []*x509.Certificate{other.cert}); !errors.Is(err, saml.ErrInvalidSignature) {
			t.Fatalf("an untrusted signer gave %v, want ErrInvalidSignature", err)
		}
	})
}

// TestRemoteSignedMetadataRollover runs the whole reception path end to
// end: an HTTPS server serves a signed aggregate whose signing key rotates,
// and the cached MetadataFunc, driven past its refresh time, re-fetches and
// re-authenticates the new document, always returning the pinned entity of
// the authenticated document and no other.
func TestRemoteSignedMetadataRollover(t *testing.T) {
	old := newSignerKey(t, "old federation key")
	next := newSignerKey(t, "new federation key")

	var version atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		// The marker changes with the version, so a caller that read the
		// refreshed document can be told apart from one served the cache.
		marker := "idp-v1"
		signer := old
		if version.Load() == 1 {
			marker, signer = "idp-v2", next
		}
		_, _ = w.Write(signAggregateBytes(t, signer, dsig.RSASHA256SignatureMethod,
			idpEntity("https://idp.example.org/metadata", marker)))
	}))
	t.Cleanup(srv.Close)

	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	fakeClock := clockwork.NewFakeClockAt(now)
	// During rollover both certificates are trusted.
	meta := samlsp.RemoteMetadata(srv.URL,
		samlsp.WithHTTPClient(srv.Client()),
		samlsp.WithMetadataSigners(old.cert, next.cert),
		samlsp.WithIdentityProviderEntityID("https://idp.example.org/metadata"),
		samlsp.WithRefreshInterval(time.Hour),
		samlsp.WithClock(dsig.NewFakeClock(fakeClock)))

	md, err := meta(t.Context())
	if err != nil {
		t.Fatalf("first fetch: %v", err)
	}
	if got := idpSSOLocation(t, md); got != "https://idp-v1.example.org/sso" {
		t.Fatalf("first fetch gave %q, want the v1 document", got)
	}

	// Rotate the served key, but stay within the refresh window: the cache
	// must keep serving the authenticated v1 document.
	version.Store(1)
	md, err = meta(t.Context())
	if err != nil {
		t.Fatalf("cached read: %v", err)
	}
	if got := idpSSOLocation(t, md); got != "https://idp-v1.example.org/sso" {
		t.Errorf("before the refresh time, got %q, want the cached v1 document", got)
	}

	// Past the refresh time, the new document is fetched and authenticated
	// against the new certificate. The first call returns the still-usable
	// cache and starts the refresh in the background; poll until it lands.
	fakeClock.Advance(2 * time.Hour)
	deadline := time.Now().Add(5 * time.Second)
	for {
		md, err = meta(t.Context())
		if err != nil {
			t.Fatalf("refreshed fetch: %v", err)
		}
		if idpSSOLocation(t, md) == "https://idp-v2.example.org/sso" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the refreshed document never arrived; still got %q", idpSSOLocation(t, md))
		}
		time.Sleep(10 * time.Millisecond)
	}
	if md.EntityID != "https://idp.example.org/metadata" {
		t.Errorf("got entity %q, want the pinned entity", md.EntityID)
	}

	// A document signed by a key the trust store does not hold is not
	// accepted, even though it is otherwise the same, pinned entity.
	unknown := newSignerKey(t, "unknown")
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(signAggregateBytes(t, unknown, dsig.RSASHA256SignatureMethod,
			idpEntity("https://idp.example.org/metadata", "idp-v3")))
	})
	fresh := samlsp.RemoteMetadata(srv.URL,
		samlsp.WithHTTPClient(srv.Client()),
		samlsp.WithMetadataSigners(old.cert, next.cert),
		samlsp.WithIdentityProviderEntityID("https://idp.example.org/metadata"),
		samlsp.WithClock(dsig.NewFakeClockAt(now.Add(3*time.Hour))))
	if _, err := fresh(t.Context()); !errors.Is(err, saml.ErrInvalidSignature) {
		t.Fatalf("an unknown signing key gave %v, want ErrInvalidSignature", err)
	}
}

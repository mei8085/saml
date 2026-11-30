package saml

import (
	"crypto/sha1" //nolint:gosec // G505: SHA-1 is how saml-bindings §3.6.4 defines the SourceID
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
)

// artifactTypeCode4 is the TypeCode of the only artifact format SAML 2.0
// defines (saml-bindings-2.0-os §3.6.4.1).
const artifactTypeCode4 = 0x0004

// artifactType4Length is the length of a decoded type 0x0004 artifact: a
// 2-byte TypeCode, a 2-byte EndpointIndex, a 20-byte SourceID and a 20-byte
// MessageHandle.
const artifactType4Length = 2 + 2 + 20 + 20

// artifactReplayKeyPrefix is prepended to the key an artifact is recorded
// under in an AssertionReplayCache. Like logoutRequestReplayKeyPrefix, it
// keeps artifacts apart from assertion IDs, which contain no colon.
const artifactReplayKeyPrefix = "Artifact:"

// maxArtifactLength is the longest SAMLart value, in bytes, that
// artifactResolutionTarget accepts. A type 0x0004 artifact is 60 characters
// of base64; the bound leaves room for other formats while keeping an
// attacker from filling the ReplayCache with large keys, or sending large
// ArtifactResolve requests to the IdP, before anything about the request is
// authenticated.
const maxArtifactLength = 256

// samlArtifact is a decoded type 0x0004 SAML artifact
// (saml-bindings-2.0-os §3.6.4).
type samlArtifact struct {
	EndpointIndex uint16
	SourceID      [20]byte
	MessageHandle [20]byte
}

// ArtifactResolutionReason says why an ArtifactResolutionTarget names the
// identity provider and endpoint it does. The values fall in two classes:
// the target of an ArtifactResolutionReasonArtifact endpoint is determined
// by the artifact and the current IdP metadata, while every other reason is
// a compatibility fallback the artifact itself does not justify, reported
// honestly so a caller can tell the two apart.
type ArtifactResolutionReason string

const (
	// ArtifactResolutionReasonArtifact: the artifact is a type 0x0004
	// artifact whose SourceID is the SHA-1 hash of the current IdP
	// metadata's entityID, and whose EndpointIndex names a SOAP
	// ArtifactResolutionService of that metadata
	// (saml-bindings-2.0-os §3.6.4.1, §3.6.5.2). This is the only binding
	// the standard defines.
	ArtifactResolutionReasonArtifact ArtifactResolutionReason = "artifact-endpoint-index"

	// ArtifactResolutionReasonIndexNotFound: a type 0x0004 artifact whose
	// SourceID belongs to the current IdP metadata, but whose
	// EndpointIndex names no SOAP ArtifactResolutionService of it. The
	// first SOAP ArtifactResolutionService is used instead, which the
	// artifact does not name.
	ArtifactResolutionReasonIndexNotFound ArtifactResolutionReason = "endpoint-index-not-in-metadata"

	// ArtifactResolutionReasonNonStandard: the SAMLart is not a type
	// 0x0004 artifact, so it carries no SourceID or EndpointIndex that
	// could identify an issuer or endpoint. It is sent unchanged to the
	// first SOAP ArtifactResolutionService for backwards compatibility
	// (only possible when RequireStandardArtifacts is false).
	ArtifactResolutionReasonNonStandard ArtifactResolutionReason = "non-standard-artifact"

	// ArtifactResolutionReasonSourceIDMismatch: the SAMLart is a type
	// 0x0004 artifact whose SourceID is not the SHA-1 hash of the current
	// IdP metadata's entityID, so the artifact cannot be attributed to the
	// only IdP this service provider trusts. It is sent to the first SOAP
	// ArtifactResolutionService for backwards compatibility (only possible
	// when RequireStandardArtifacts is false); with
	// RequireStandardArtifacts the artifact is refused instead.
	ArtifactResolutionReasonSourceIDMismatch ArtifactResolutionReason = "artifact-source-id-mismatch"
)

// ArtifactResolutionTarget is the binding decision for a SAMLart: the
// identity provider the artifact is resolved against, the endpoint the
// ArtifactResolve is sent to, the binding that endpoint uses, and why this
// target was chosen. ArtifactResolutionTarget returns it, and
// ParseResponse sends its SOAP ArtifactResolve to exactly the endpoint the
// same decision names, so the explanation and the request never diverge.
type ArtifactResolutionTarget struct {
	// IdentityProvider is the IdP metadata the decision was taken
	// against: the ServiceProvider's current IDPMetadata. It is nil only
	// when no IdP metadata is configured, in which case
	// ArtifactResolutionTarget returns an error instead.
	IdentityProvider *EntityDescriptor

	// IdentityProviderEntityID is the entityID of IdentityProvider,
	// repeated for callers that do not want to dereference the metadata.
	IdentityProviderEntityID string

	// Endpoint is the ArtifactResolutionService the ArtifactResolve is
	// sent to.
	Endpoint IndexedEndpoint

	// Reason is why Endpoint was chosen; see the ArtifactResolutionReason
	// values. CompatibleFallback reports whether the reason is one of the
	// compatibility fallbacks, rather than the endpoint the artifact
	// itself names.
	Reason ArtifactResolutionReason

	// CompatibleFallback is false only for
	// ArtifactResolutionReasonArtifact, where the artifact's EndpointIndex
	// determines the endpoint. It is true for every other reason, each of
	// which falls back to the first SOAP ArtifactResolutionService even
	// though the artifact does not name it.
	CompatibleFallback bool
}

// decodeArtifact decodes the base64 SAMLart value s as a type 0x0004
// artifact. The error matches ErrMalformedMessage when s is not base64 of
// 44 bytes, and ErrUnsupported when its TypeCode is not 0x0004.
func decodeArtifact(s string) (*samlArtifact, error) {
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, classify(fmt.Errorf("artifact is not valid base64: %w", err), ErrMalformedMessage)
	}
	if len(raw) < 2 {
		return nil, classify(fmt.Errorf("artifact is %d bytes long, too short for a TypeCode", len(raw)), ErrMalformedMessage)
	}
	if typeCode := binary.BigEndian.Uint16(raw[0:2]); typeCode != artifactTypeCode4 {
		return nil, classify(fmt.Errorf("artifact has TypeCode 0x%04x, only 0x0004 is supported", typeCode), ErrUnsupported)
	}
	if len(raw) != artifactType4Length {
		return nil, classify(fmt.Errorf("type 0x0004 artifact is %d bytes long, expected %d", len(raw), artifactType4Length), ErrMalformedMessage)
	}
	a := &samlArtifact{EndpointIndex: binary.BigEndian.Uint16(raw[2:4])}
	copy(a.SourceID[:], raw[4:24])
	copy(a.MessageHandle[:], raw[24:44])
	return a, nil
}

// artifactSourceID returns the SourceID an IdP with entityID puts in its
// artifacts: the SHA-1 hash of its entity ID (saml-bindings-2.0-os §3.6.4.1).
func artifactSourceID(entityID string) [20]byte {
	return sha1.Sum([]byte(entityID)) //nolint:gosec // G401: mandated by saml-bindings §3.6.4.1
}

// firstSOAPArtifactResolutionService returns the first SOAP
// ArtifactResolutionService of idpMetadata, together with its index when it
// comes from the indexed list. The deprecated IDPSSODescriptor list is
// consulted first, as GetArtifactBindingLocation does, so a caller that
// changed it after parsing the metadata gets what it set. ok is false when
// the metadata has no SOAP ArtifactResolutionService.
func firstSOAPArtifactResolutionService(idpMetadata *EntityDescriptor) (endpoint IndexedEndpoint, ok bool) {
	if location := getArtifactBindingLocation(idpMetadata, SOAPBinding); location != "" {
		return IndexedEndpoint{Binding: SOAPBinding, Location: location}, true
	}
	for _, idpSSODescriptor := range idpMetadata.IDPSSODescriptors {
		for _, ars := range idpSSODescriptor.SSODescriptor.ArtifactResolutionServices {
			if ars.Binding == SOAPBinding {
				return ars, true
			}
		}
	}
	return IndexedEndpoint{}, false
}

// artifactResolutionTarget decides which IdP and ArtifactResolutionService
// an ArtifactResolve for artifactID is sent to, and why. It is the single
// place that decision is made: ArtifactResolutionTarget exposes it to
// callers, and both MakeArtifactResolveRequest and ParseResponse send the
// request to the endpoint it returns. The decoded type 0x0004 artifact is
// returned alongside the target for the replay record, or nil when
// artifactID is not one.
//
// A decoded type 0x0004 artifact is interpreted against the current IdP
// metadata: its SourceID must be the SHA-1 hash of the metadata's entityID
// and its EndpointIndex selects the indexed SOAP
// ArtifactResolutionService it names (saml-bindings-2.0-os §3.6.4.1,
// §3.6.5.2). When the metadata is replaced, a later resolution is decided
// against the replacement, since nothing about an artifact is remembered
// from an earlier metadata. An artifact whose SourceID does not belong to
// the current IdP metadata cannot be attributed to the only IdP this
// service provider trusts: with RequireStandardArtifacts it is refused, and
// without it the request falls back to the first SOAP
// ArtifactResolutionService, with a reason that marks the fallback as
// compatibility behaviour. The same fallback, with
// ArtifactResolutionReasonIndexNotFound, applies when the artifact does
// belong to the IdP but no SOAP ArtifactResolutionService of the current
// metadata carries its EndpointIndex: the SourceID still identifies the
// issuer, so the artifact can be resolved, just not at the endpoint it
// names. A SAMLart that is not a type 0x0004 artifact is handled like an
// unattributable one, with ArtifactResolutionReasonNonStandard, and is
// refused outright only when RequireStandardArtifacts is set. Whatever
// RequireStandardArtifacts says, a SAMLart longer than maxArtifactLength
// or with bytes outside printable ASCII is refused.
func (sp *ServiceProvider) artifactResolutionTarget(artifactID string) (*ArtifactResolutionTarget, *samlArtifact, error) {
	if sp.IDPMetadata == nil {
		return nil, nil, classify(errors.New("cannot resolve the artifact: the IdP metadata is not set"), ErrMissingElement)
	}

	// These bounds are checked before anything is decoded, whatever
	// RequireStandardArtifacts says: they protect the ReplayCache and the
	// IdP from oversized or non-text SAMLart values.
	if len(artifactID) > maxArtifactLength {
		return nil, nil, classify(fmt.Errorf("artifact is %d bytes long, longer than %d", len(artifactID), maxArtifactLength), ErrMalformedMessage)
	}
	for i := 0; i < len(artifactID); i++ {
		if c := artifactID[i]; c <= ' ' || c > '~' {
			return nil, nil, classify(fmt.Errorf("artifact contains the byte 0x%02x, which is not printable ASCII", c), ErrMalformedMessage)
		}
	}

	artifact, decodeErr := decodeArtifact(artifactID)
	if decodeErr != nil {
		// A SAMLart that is not a type 0x0004 artifact carries no
		// SourceID or EndpointIndex, so nothing about it identifies an
		// issuer or endpoint.
		if sp.RequireStandardArtifacts {
			return nil, nil, decodeErr
		}
		target, err := sp.compatibilityTarget(ArtifactResolutionReasonNonStandard)
		return target, nil, err
	}

	if sp.IDPMetadata.EntityID == "" {
		return nil, nil, classify(errors.New("cannot check the artifact SourceID: the IdP metadata has no entityID"), ErrMissingElement)
	}
	if want := artifactSourceID(sp.IDPMetadata.EntityID); subtle.ConstantTimeCompare(want[:], artifact.SourceID[:]) != 1 {
		if sp.RequireStandardArtifacts {
			return nil, nil, classify(fmt.Errorf("artifact SourceID %x is not the SHA-1 hash of the IdP entityID %q", artifact.SourceID, sp.IDPMetadata.EntityID), ErrIssuerMismatch)
		}
		target, err := sp.compatibilityTarget(ArtifactResolutionReasonSourceIDMismatch)
		return target, nil, err
	}

	// The artifact belongs to the current IdP metadata; its EndpointIndex
	// names the SOAP ArtifactResolutionService to use, when the metadata
	// has one with that index.
	for _, idpSSODescriptor := range sp.IDPMetadata.IDPSSODescriptors {
		for _, ars := range idpSSODescriptor.SSODescriptor.ArtifactResolutionServices {
			if ars.Binding == SOAPBinding && ars.Index == int(artifact.EndpointIndex) {
				return &ArtifactResolutionTarget{
					IdentityProvider:         sp.IDPMetadata,
					IdentityProviderEntityID: sp.IDPMetadata.EntityID,
					Endpoint:                 ars,
					Reason:                   ArtifactResolutionReasonArtifact,
				}, artifact, nil
			}
		}
	}

	// The SourceID is this IdP's, so the artifact is attributable even
	// though no SOAP ArtifactResolutionService of the current metadata
	// carries its EndpointIndex; fall back to the first one, in both
	// strict and lenient mode.
	target, err := sp.compatibilityTarget(ArtifactResolutionReasonIndexNotFound)
	return target, artifact, err
}

// compatibilityTarget returns the first SOAP ArtifactResolutionService of
// the current IdP metadata, marked with the compatibility fallback reason.
// It is reached when the artifact did not determine an endpoint: in lenient
// mode for every reason, and in either mode for
// ArtifactResolutionReasonIndexNotFound, where the SourceID still
// attributes the artifact to the IdP even though its EndpointIndex names no
// endpoint of the current metadata.
func (sp *ServiceProvider) compatibilityTarget(reason ArtifactResolutionReason) (*ArtifactResolutionTarget, error) {
	endpoint, ok := firstSOAPArtifactResolutionService(sp.IDPMetadata)
	if !ok {
		return nil, classify(errors.New("the IdP metadata has no SOAP ArtifactResolutionService"), ErrMissingElement)
	}
	return &ArtifactResolutionTarget{
		IdentityProvider:         sp.IDPMetadata,
		IdentityProviderEntityID: sp.IDPMetadata.EntityID,
		Endpoint:                 endpoint,
		Reason:                   reason,
		CompatibleFallback:       true,
	}, nil
}

// ArtifactResolutionTarget returns the identity provider, endpoint and
// binding the ArtifactResolve for artifactID is sent to, and the reason
// that target was chosen. ParseResponse makes the same call and posts its
// SOAP request to the returned endpoint, so a caller that inspects the
// target sees the decision the actual request uses.
//
// A type 0x0004 artifact whose SourceID is the SHA-1 hash of the current
// IdP metadata's entityID and whose EndpointIndex names a SOAP
// ArtifactResolutionService of it returns ArtifactResolutionReasonArtifact
// and that endpoint: a binding the artifact itself determines. When the
// index names no endpoint, or the SAMLart is not a type 0x0004 artifact or
// names another issuer, the resolution falls back to the first SOAP
// ArtifactResolutionService and reports one of the compatibility reasons
// with CompatibleFallback set. The non-standard and SourceID-mismatch
// fallbacks only happen when RequireStandardArtifacts is false; the
// index-not-found fallback is used either way, since the SourceID still
// attributes the artifact to the IdP. With RequireStandardArtifacts, an
// artifact that cannot be attributed to the current IdP metadata fails
// instead. The error matches ErrArtifactResolution only when wrapped by
// ParseResponse; here it matches the more specific ErrMalformedMessage,
// ErrUnsupported, ErrIssuerMismatch or ErrMissingElement.
func (sp *ServiceProvider) ArtifactResolutionTarget(artifactID string) (*ArtifactResolutionTarget, error) {
	target, _, err := sp.artifactResolutionTarget(artifactID)
	return target, err
}

// consumeArtifact records the artifact in the ReplayCache, if one is set,
// refusing it if it was recorded before. A type 0x0004 artifact is recorded
// by its SourceID and MessageHandle, so that the same message cannot be
// resolved again through another EndpointIndex; any other artifact by its
// value. The record is kept for the issue delay (see maxIssueDelay), which bounds how long an
// IdP should keep an artifact resolvable (saml-bindings-2.0-os §3.6.5.2).
// It is called only once the artifact has resolved to a verified Response,
// because anyone can make a SAMLart with the right SourceID.
func (sp *ServiceProvider) consumeArtifact(artifactID string, artifact *samlArtifact) error {
	if sp.ReplayCache == nil {
		return nil
	}
	key := artifactReplayKeyPrefix + "raw:" + artifactID
	if artifact != nil {
		key = artifactReplayKeyPrefix + hex.EncodeToString(artifact.SourceID[:]) + ":" + hex.EncodeToString(artifact.MessageHandle[:])
	}
	if err := sp.ReplayCache.Consume(key, sp.now().Add(sp.maxIssueDelay())); err != nil {
		return fmt.Errorf("artifact: %w", err)
	}
	return nil
}

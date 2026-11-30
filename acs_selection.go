package saml

import "fmt"

// ACSSelectionBasis identifies the rule by which the IdP chose the
// assertion consumer service (ACS) that a Response is sent to. It tells an
// operator why the endpoint of ACSSelection was used, as opposed to some
// other endpoint that the service provider's metadata lists.
type ACSSelectionBasis string

const (
	// ACSSelectedByIndex means the AuthnRequest named the endpoint by its
	// AssertionConsumerServiceIndex (saml-core-2.0-os §3.4.1). The endpoint
	// is used whatever its binding; a binding the IdP cannot send with is
	// reported separately, as UnsupportedBinding.
	ACSSelectedByIndex ACSSelectionBasis = "AssertionConsumerServiceIndex"

	// ACSSelectedByURL means the AuthnRequest named the endpoint by its
	// AssertionConsumerServiceURL, and the endpoint was matched on that
	// Location, and, when StrictACSBinding is set, on the ProtocolBinding
	// too (saml-core-2.0-os §3.4.1).
	ACSSelectedByURL ACSSelectionBasis = "AssertionConsumerServiceURL"

	// ACSSelectedByDefaultIsDefaultTrue means the request named no
	// endpoint, and saml-metadata-2.0-os §2.2.3 picked the first endpoint
	// the IdP can send to that has isDefault="true".
	ACSSelectedByDefaultIsDefaultTrue ACSSelectionBasis = `default isDefault="true"`

	// ACSSelectedByDefaultNotFalse means the request named no endpoint,
	// no sendable endpoint has isDefault="true", and
	// saml-metadata-2.0-os §2.2.3 picked the first sendable endpoint
	// without isDefault="false".
	ACSSelectedByDefaultNotFalse ACSSelectionBasis = `default not isDefault="false"`

	// ACSSelectedByDefaultFirst means the request named no endpoint,
	// every sendable endpoint has isDefault="false", and
	// saml-metadata-2.0-os §2.2.3 picked the first one in the sequence.
	ACSSelectedByDefaultFirst ACSSelectionBasis = "default first"
)

// String returns a phrase describing the rule, for logs.
func (b ACSSelectionBasis) String() string {
	switch b {
	case ACSSelectedByIndex:
		return "the request's AssertionConsumerServiceIndex"
	case ACSSelectedByURL:
		return "the request's AssertionConsumerServiceURL"
	case ACSSelectedByDefaultIsDefaultTrue:
		return `the saml-metadata §2.2.3 default: the first sendable endpoint with isDefault="true"`
	case ACSSelectedByDefaultNotFalse:
		return `the saml-metadata §2.2.3 default: the first sendable endpoint without isDefault="false"`
	case ACSSelectedByDefaultFirst:
		return "the saml-metadata §2.2.3 default: the first sendable endpoint in the sequence"
	default:
		return string(b)
	}
}

// ACSSelection explains how the IdP chose the assertion consumer service
// that a Response is sent to. An operator reads it to learn which service
// provider metadata was used, which endpoint of it was chosen, and why.
//
// IdpAuthnRequest.ACSSelection records it together with SPSSODescriptor and
// ACSEndpoint, so it describes the endpoint the Response is actually sent
// to, not a second choice that could differ from it: Endpoint is the same
// pointer as IdpAuthnRequest.ACSEndpoint. It names only that endpoint: it
// says nothing about the other endpoints of the metadata, which are not
// thereby authorized.
type ACSSelection struct {
	// EntityID is the entity ID of the service provider metadata that was
	// used, the metadata held in IdpAuthnRequest.ServiceProviderMetadata.
	EntityID string

	// SPSSODescriptorIndex is the index, in that metadata's
	// SPSSODescriptors, of the descriptor that lists the endpoint. Service
	// provider metadata may hold several (saml-metadata-2.0-os §2.4.4);
	// this names the one actually used, so that the choice can be traced
	// even when they list the same locations or indexes.
	SPSSODescriptorIndex int

	// SPSSODescriptor is the descriptor that lists the endpoint: the same
	// value as IdpAuthnRequest.SPSSODescriptor, a copy taken from the
	// metadata.
	SPSSODescriptor *SPSSODescriptor

	// Endpoint is the endpoint that was chosen: the same value, including
	// the same pointer, as IdpAuthnRequest.ACSEndpoint. Its Binding and
	// Location are the ones the Response is sent with, and its Index and
	// IsDefault are those the metadata carried.
	Endpoint *IndexedEndpoint

	// Binding is Endpoint.Binding, the binding the Response is sent with.
	Binding string

	// Basis is the rule that chose Endpoint.
	Basis ACSSelectionBasis

	// RequestIndex is the AssertionConsumerServiceIndex the AuthnRequest
	// named, if any.
	RequestIndex string

	// RequestURL is the AssertionConsumerServiceURL the AuthnRequest
	// named, if any.
	RequestURL string

	// RequestProtocolBinding is the ProtocolBinding the AuthnRequest
	// named, if any. With StrictACSBinding it is part of the choice; a
	// Basis of ACSSelectedByIndex ignores it, as the index alone names the
	// endpoint.
	RequestProtocolBinding string

	// StrictACSBinding reports whether StrictACSBinding applied to the
	// request when the endpoint was chosen: its ProtocolBinding, if it
	// named one, had to match the selected endpoint's Binding. It is false
	// for an IdP-initiated request, which names no ProtocolBinding.
	StrictACSBinding bool
}

// String returns a one-line explanation of the selection, for logs.
//
// It names the chosen endpoint only. An operator reading it must not take
// the other endpoints of the metadata to be authorized by it: the IdP
// sends the Response to Endpoint, and to no other.
func (s ACSSelection) String() string {
	if s.Endpoint == nil {
		return fmt.Sprintf("no assertion consumer service in service provider %q", s.EntityID)
	}
	return fmt.Sprintf("assertion consumer service %q (binding %q, index %d) in SPSSODescriptor %d of service provider %q, chosen by %s",
		s.Endpoint.Location, s.Endpoint.Binding, s.Endpoint.Index, s.SPSSODescriptorIndex, s.EntityID, s.Basis)
}

// setACSSelection records the chosen endpoint and why it was chosen. It is
// called by selectACSEndpointBy, so that the explanation and the endpoint
// used to send the Response are one decision.
func (req *IdpAuthnRequest) setACSSelection(descriptorIndex int, endpoint *IndexedEndpoint, basis ACSSelectionBasis) {
	selection := &ACSSelection{
		SPSSODescriptorIndex:   descriptorIndex,
		SPSSODescriptor:        req.SPSSODescriptor,
		Endpoint:               endpoint,
		Binding:                endpoint.Binding,
		Basis:                  basis,
		RequestIndex:           req.Request.AssertionConsumerServiceIndex,
		RequestURL:             req.Request.AssertionConsumerServiceURL,
		RequestProtocolBinding: req.Request.ProtocolBinding,
		StrictACSBinding:       req.strictACSBinding(),
	}
	if req.ServiceProviderMetadata != nil {
		selection.EntityID = req.ServiceProviderMetadata.EntityID
	}
	req.ACSSelection = selection
}

// SetACSSelection records descriptor, the SPSSODescriptor at
// descriptorIndex in the service provider metadata, and endpoint, an
// assertion consumer service it lists, as the endpoint the Response is
// sent to, and explains with basis why endpoint was chosen. It sets
// ACSEndpoint and SPSSODescriptor too, and records the AuthnRequest's
// AssertionConsumerServiceIndex, AssertionConsumerServiceURL and
// ProtocolBinding in the explanation.
//
// Packages that choose the endpoint themselves, such as x/samlidp with a
// custom SAML binding, use it so that ACSSelection describes the endpoint
// the Response is sent to and not one that was considered and passed over.
// A basis of "" is kept as is: the explanation then says only that the
// endpoint was chosen by the caller.
func (req *IdpAuthnRequest) SetACSSelection(descriptorIndex int, descriptor *SPSSODescriptor, endpoint *IndexedEndpoint, basis ACSSelectionBasis) {
	if req == nil || endpoint == nil {
		return
	}
	req.SPSSODescriptor = descriptor
	req.ACSEndpoint = endpoint
	req.setACSSelection(descriptorIndex, endpoint, basis)
}

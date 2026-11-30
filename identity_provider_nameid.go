package saml

import "fmt"

const (
	// encryptedNameIDFormat is the format an AuthnRequest's NameIDPolicy
	// names to ask for an encrypted identifier (saml-core §8.3.9). It places
	// no constraint on the format of the NameID itself.
	encryptedNameIDFormat = "urn:oasis:names:tc:SAML:2.0:nameid-format:encrypted"

	// entityNameIDFormat is the entity identifier format (saml-core §8.3.6).
	entityNameIDFormat = "urn:oasis:names:tc:SAML:2.0:nameid-format:entity"
)

// makeAssertionNameID returns the NameID that DefaultAssertionMaker puts in
// the Subject of the assertion it makes for session.
//
// The format is session.NameIDFormat, or transient if it is empty, as
// before. NameQualifier and SPNameQualifier are only set for the persistent
// and transient formats, the only ones that define them (saml-core §2.2.2,
// §8.3.7, §8.3.8). A session that records qualifiers
// (Session.NameQualifier and Session.SPNameQualifier) keeps the ones it was
// issued, so the NameID is the same complete identity at every login and in
// a later LogoutRequest, whether sent in the clear or as an EncryptedID. A
// session that records none is qualified from the request, as before. When
// req.IDP.EnforceNameIDPolicy is set, the request's NameIDPolicy is also
// enforced (see checkNameIDPolicy).
func (req *IdpAuthnRequest) makeAssertionNameID(session *Session) (*NameID, error) {
	format := session.NameIDFormat
	if format == "" {
		format = string(TransientNameIDFormat)
	}
	nameID := &NameID{Format: format, Value: session.NameID}

	nameQualifier, spNameQualifier := req.sessionNameIDQualifiers(session)
	if req.IDP.EnforceNameIDPolicy {
		requested, err := req.checkNameIDPolicy(format)
		if err != nil {
			return nil, err
		}
		if requested != "" {
			spNameQualifier = requested
			// saml-core §3.4.1.1 requires the requested SPNameQualifier
			// in the NameID, whatever its format, except the entity
			// format, for which it MUST be omitted (§8.3.6).
			if format != entityNameIDFormat {
				nameID.SPNameQualifier = requested
			}
		}
	}

	if nameIDFormatDefinesQualifiers(format) {
		nameID.NameQualifier = nameQualifier
		if nameID.SPNameQualifier == "" {
			nameID.SPNameQualifier = spNameQualifier
		}
	}
	return nameID, nil
}

// sessionNameIDQualifiers returns the NameQualifier and SPNameQualifier a
// NameID is issued with for a session that records none of its own: the
// IdP's entity ID and the service provider's entity ID. A session that
// records qualifiers keeps the ones it was issued, so an assertion and a
// later logout name the same complete identity. The EnforceNameIDPolicy
// SPNameQualifier override is not applied here; makeAssertionNameID applies
// it on top.
func (req *IdpAuthnRequest) sessionNameIDQualifiers(session *Session) (nameQualifier, spNameQualifier string) {
	if session.NameQualifier != "" || session.SPNameQualifier != "" {
		return session.NameQualifier, session.SPNameQualifier
	}
	nameQualifier = req.IDP.entityID()
	if req.ServiceProviderMetadata != nil {
		spNameQualifier = req.ServiceProviderMetadata.EntityID
	}
	return nameQualifier, spNameQualifier
}

// NameIDQualifiers returns the NameQualifier and SPNameQualifier that a
// NameID of the given format issued for this request carries, so a
// SessionProvider can record them on the session it creates
// (Session.NameQualifier and Session.SPNameQualifier). Recording them makes
// the session scoped: IdpLogoutRequest.MatchesSession then only matches a
// logout request whose NameID carries the same qualifiers, and sessions of
// the same NameID value in different scoping domains stay separate. It
// returns empty strings for a format that does not define qualifiers
// (see nameIDFormatDefinesQualifiers). This is the value
// DefaultAssertionMaker puts in the assertion for a session that records no
// qualifiers of its own and whose request names no SPNameQualifier.
func (req *IdpAuthnRequest) NameIDQualifiers(format string) (nameQualifier, spNameQualifier string) {
	if !nameIDFormatDefinesQualifiers(format) {
		return "", ""
	}
	return req.sessionNameIDQualifiers(&Session{})
}

// nameIDFormatDefinesQualifiers reports whether format defines the use of
// the NameQualifier and SPNameQualifier attributes. saml-core §2.2.2 says
// they SHOULD be omitted for the others.
func nameIDFormatDefinesQualifiers(format string) bool {
	return format == string(PersistentNameIDFormat) || format == string(TransientNameIDFormat)
}

// checkNameIDPolicy checks the request's NameIDPolicy against a NameID of
// the given format, as saml-core §3.4.1.1 requires: a Format other than
// unspecified or encrypted must be the one issued. It returns the
// SPNameQualifier the policy asks for, if any, or a *StatusError with
// Requester and InvalidNameIDPolicy if the policy cannot be satisfied.
func (req *IdpAuthnRequest) checkNameIDPolicy(format string) (string, error) {
	policy := req.Request.NameIDPolicy
	if policy == nil {
		return "", nil
	}
	if policy.Format != nil {
		switch requested := *policy.Format; requested {
		case "", string(UnspecifiedNameIDFormat), encryptedNameIDFormat, format:
		default:
			return "", &StatusError{
				TopLevel:    StatusRequester,
				SecondLevel: StatusInvalidNameIDPolicy,
				Message:     fmt.Sprintf("the name identifier format %s is not supported", requested),
			}
		}
	}
	if policy.SPNameQualifier == nil {
		return "", nil
	}
	return *policy.SPNameQualifier, nil
}

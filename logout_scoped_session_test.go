package saml

import (
	"errors"
	"net/http"
	"testing"

	"github.com/beevik/etree"
	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

// scopedSessions replaces the test's sessions with two that share a NameID
// value but belong to different SP scoping domains, plus an unscoped one,
// as a SessionProvider that records qualifiers stores them.
func scopedSessions(test *sloTest) {
	test.sessions.sessions = []*Session{
		{
			ID:              "scoped-a",
			NameID:          sloTestNameID,
			Index:           sloTestSessionIndex,
			NameQualifier:   test.IDP.MetadataURL.String(),
			SPNameQualifier: test.SP.MetadataURL.String(),
		},
		{
			ID:              "scoped-b",
			NameID:          sloTestNameID,
			Index:           "index-b",
			NameQualifier:   test.IDP.MetadataURL.String(),
			SPNameQualifier: "https://other-sp.example.com/metadata",
		},
		{
			ID:     "unscoped",
			NameID: sloTestNameID,
			Index:  "index-unscoped",
		},
	}
}

// scopedLogoutRequest returns an unsigned LogoutRequest whose NameID names
// the principal in spNameQualifier's scope, with sessionIndex, or no
// SessionIndex when sessionIndex is empty.
func (test *sloTest) scopedLogoutRequest(spNameQualifier, sessionIndex string) *LogoutRequest {
	req := test.SP.makeUnsignedLogoutRequest(test.IDP.LogoutURL.String(), sloTestNameID)
	req.NameID.NameQualifier = test.IDP.MetadataURL.String()
	req.NameID.SPNameQualifier = spNameQualifier
	if sessionIndex != "" {
		req.setSessionIndexes([]SessionIndex{{Value: sessionIndex}})
	}
	return req
}

// invalidatedIDs returns the IDs of the sessions invalidated so far.
func (test *sloTest) invalidatedIDs() []string {
	ids := make([]string, 0, len(test.sessions.invalidated))
	for _, session := range test.sessions.invalidated {
		ids = append(ids, session.ID)
	}
	return ids
}

// A logout request in an SP's scope ends only the session in that scope,
// leaving sessions of the same NameID value in other scopes, and unscoped
// sessions, alone. It works with the NameID in the clear and as an
// EncryptedID, which decrypts to the same qualified NameID.
func TestIDPServeSLOScopedSession(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		name := "plaintext NameID"
		if encrypted {
			name = "encrypted NameID"
		}
		t.Run(name, func(t *testing.T) {
			test := newSLOTest(t)
			scopedSessions(test)

			logoutRequest := test.scopedLogoutRequest(test.SP.MetadataURL.String(), sloTestSessionIndex)
			if encrypted {
				logoutRequest.EncryptedID = encryptedNameID(t, logoutRequest.NameID.Element(), test.IDP.Certificate)
				logoutRequest.NameID = nil
			}

			w := test.serve(test.redirectRequest(t, logoutRequest))
			resp, err := test.SP.ParseLogoutResponse(spRequestForResponse(t, w), []string{logoutRequest.ID})
			assert.NilError(t, err)
			assert.Check(t, is.Equal(StatusSuccess, resp.Status.StatusCode.Value))
			assert.Check(t, is.DeepEqual([]string{"scoped-a"}, test.invalidatedIDs()))
		})
	}
}

// A logout request whose NameID is qualified for another scope ends no
// scoped session. The unscoped session still matches, since it records no
// qualifiers and keeps the original value-only semantics.
func TestIDPServeSLOOtherScopeDoesNotEndScopedSession(t *testing.T) {
	test := newSLOTest(t)
	scopedSessions(test)

	logoutRequest := test.scopedLogoutRequest("https://other-sp.example.com/metadata", "index-b")
	w := test.serve(test.redirectRequest(t, logoutRequest))
	resp, err := test.SP.ParseLogoutResponse(spRequestForResponse(t, w), []string{logoutRequest.ID})
	assert.NilError(t, err)
	assert.Check(t, is.Equal(StatusSuccess, resp.Status.StatusCode.Value))
	assert.Check(t, is.DeepEqual([]string{"scoped-b"}, test.invalidatedIDs()))
}

// A request in an unknown scope matches neither scoped session; only the
// unscoped one is ended, and the scoped sessions are untouched.
func TestIDPServeSLOUnknownScopeLeavesScopedSessions(t *testing.T) {
	test := newSLOTest(t)
	scopedSessions(test)

	// No SessionIndex: every stored session the request matches is ended,
	// as a SOAP logout would end them.
	logoutRequest := test.scopedLogoutRequest("https://unknown-sp.example.com/metadata", "")
	w := test.serve(test.redirectRequest(t, logoutRequest))
	resp, err := test.SP.ParseLogoutResponse(spRequestForResponse(t, w), []string{logoutRequest.ID})
	assert.NilError(t, err)
	assert.Check(t, is.Equal(StatusSuccess, resp.Status.StatusCode.Value))
	assert.Check(t, is.DeepEqual([]string{"unscoped"}, test.invalidatedIDs()))
}

// A request whose decrypted NameID carries no SPNameQualifier does not match
// a scoped session that has one.
func TestIDPServeSLOUnqualifiedRequestDoesNotEndScopedSession(t *testing.T) {
	test := newSLOTest(t)
	scopedSessions(test)

	logoutRequest := test.SP.makeUnsignedLogoutRequest(test.IDP.LogoutURL.String(), sloTestNameID)
	logoutRequest.NameID.NameQualifier = test.IDP.MetadataURL.String()
	logoutRequest.NameID.SPNameQualifier = ""
	logoutRequest.setSessionIndexes([]SessionIndex{{Value: sloTestSessionIndex}})

	w := test.serve(test.redirectRequest(t, logoutRequest))
	resp, err := test.SP.ParseLogoutResponse(spRequestForResponse(t, w), []string{logoutRequest.ID})
	assert.NilError(t, err)
	assert.Check(t, is.Equal(StatusSuccess, resp.Status.StatusCode.Value))
	assert.Check(t, is.Len(test.invalidatedIDs(), 0))
	assert.Check(t, is.Equal(http.StatusFound, w.Code))
}

// An EncryptedID decrypts to the qualified NameID it holds, qualifiers and
// all, so the decrypted identifier names the same complete identity as the
// plaintext one: Validate recovers both qualifiers, and MatchesSession
// accepts it for the scoped session and rejects it for another scope.
func TestEncryptedIDKeepsQualifiers(t *testing.T) {
	test := newSLOTest(t)
	scopedSessions(test)

	logoutRequest := test.scopedLogoutRequest(test.SP.MetadataURL.String(), sloTestSessionIndex)
	logoutRequest.EncryptedID = encryptedNameID(t, logoutRequest.NameID.Element(), test.IDP.Certificate)
	logoutRequest.NameID = nil

	req, err := NewIdpLogoutRequest(&test.IDP, test.redirectRequest(t, logoutRequest))
	assert.NilError(t, err)
	assert.NilError(t, req.Validate())
	assert.Assert(t, req.Request.NameID != nil)
	assert.Check(t, is.Equal(sloTestNameID, req.Request.NameID.Value))
	assert.Check(t, is.Equal(test.IDP.MetadataURL.String(), req.Request.NameID.NameQualifier))
	assert.Check(t, is.Equal(test.SP.MetadataURL.String(), req.Request.NameID.SPNameQualifier))

	// The decrypted identity matches the session in its own scope, and not
	// the one in another scope.
	assert.Check(t, req.MatchesSession(test.sessions.sessions[0]))
	assert.Check(t, !req.MatchesSession(test.sessions.sessions[1]))
}

// An EncryptedID that cannot be decrypted, or that does not hold a NameID,
// fails validation with a classified error and reaches no
// SessionInvalidator, so the failure is explicit rather than ending a
// session by value alone.
func TestScopedSessionRejectsBadEncryptedID(t *testing.T) {
	for _, tc := range []struct {
		name    string
		setup   func(t *testing.T, test *sloTest, req *LogoutRequest)
		wantErr error
	}{
		{
			name: "cannot decrypt",
			setup: func(t *testing.T, test *sloTest, req *LogoutRequest) {
				req.EncryptedID = encryptedNameID(t, req.NameID.Element(), test.SP.Certificate)
			},
			wantErr: ErrDecryptionFailed,
		},
		{
			name: "holds an Issuer, not a NameID",
			setup: func(t *testing.T, test *sloTest, req *LogoutRequest) {
				issuer := etree.NewElement("saml:Issuer")
				issuer.SetText("x")
				req.EncryptedID = encryptedNameID(t, issuer, test.IDP.Certificate)
			},
			wantErr: ErrUnsupported,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			test := newSLOTest(t)
			scopedSessions(test)
			logoutRequest := test.scopedLogoutRequest(test.SP.MetadataURL.String(), sloTestSessionIndex)
			tc.setup(t, test, logoutRequest)
			logoutRequest.NameID = nil

			req, err := NewIdpLogoutRequest(&test.IDP, test.redirectRequest(t, logoutRequest))
			assert.NilError(t, err)
			assert.Check(t, errors.Is(req.Validate(), tc.wantErr))
			assert.Check(t, is.Equal(http.StatusBadRequest, test.serve(test.redirectRequest(t, logoutRequest)).Code))
			assert.Check(t, is.Equal(0, test.sessions.calls))
		})
	}
}

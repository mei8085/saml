package saml

import (
	"bytes"
	"compress/flate"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"testing"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

// A SOAP (back-channel only) SP-initiated logout records one result per
// other participant, and its PartialLogout answer agrees with them.
func TestLogoutResultsSOAPOnlySPInitiated(t *testing.T) {
	st := newSOAPLogoutTest(t)
	recorder := &recordingSessionProvider{trackingSessionProvider: st.sessions}
	st.idp.SessionProvider = recorder

	soapOK := st.addSOAPParticipant(t)
	soapFailing := st.addSOAPParticipant(t)
	soapFailing.respond = func(sp *ServiceProvider, req *LogoutRequest) []byte {
		return soapLogoutResponseBody(sp, req.ID, StatusResponder, nil)
	}
	frontChannelOnly := st.sps[1] // no SOAP endpoint
	st.login(t, st.initiator, soapOK.sp, soapFailing.sp, frontChannelOnly)

	req := st.logoutRequest(t, st.initiator, nil)
	w := st.postSOAP(soapEnvelopeBytes(t, req))
	resp := soapLogoutResponse(t, st.initiator, w)
	checkStatus(t, resp, StatusSuccess, StatusPartialLogout)

	assert.Check(t, is.Equal(1, recorder.calls))
	assert.Check(t, is.Len(recorder.results, 3))
	assert.Check(t, is.Equal(ParticipantLogoutCompleted, resultFor(t, recorder.results, soapOK.sp.MetadataURL.String()).Status))
	assert.Check(t, is.Equal(ParticipantLogoutFailed, resultFor(t, recorder.results, soapFailing.sp.MetadataURL.String()).Status))
	// No browser: a front-channel-only participant cannot be reached.
	assert.Check(t, is.Equal(ParticipantLogoutUnconfirmed, resultFor(t, recorder.results, frontChannelOnly.MetadataURL.String()).Status))
}

// A logout state written by an earlier version, which kept only the entity
// IDs of failed participants and a count of dropped ones, is read as the
// new results: failed participants are ParticipantLogoutFailed and the
// dropped count is ParticipantLogoutUnconfirmed.
func TestLogoutStateMigratesFailedAndDropped(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	old := &logoutState{
		Expires: TimeNow().Add(LogoutStateLifetime),
		Failed:  []string{"https://failed.example.com/metadata"},
		Dropped: 2,
	}
	payload, err := json.Marshal(old)
	assert.NilError(t, err)
	var compressed bytes.Buffer
	fw, err := flate.NewWriter(&compressed, flate.BestCompression)
	assert.NilError(t, err)
	_, err = fw.Write(payload)
	assert.NilError(t, err)
	assert.NilError(t, fw.Close())
	encoded := logoutStateDeflatedPrefix + base64.RawURLEncoding.EncodeToString(compressed.Bytes())
	signer, err := test.IDP.logoutStateSigner()
	assert.NilError(t, err)
	digest := sha256.Sum256([]byte(logoutStateSignaturePrefix + encoded))
	signature, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	assert.NilError(t, err)

	decoded, err := test.IDP.decodeLogoutState(encoded + "." + base64.RawURLEncoding.EncodeToString(signature))
	assert.NilError(t, err)
	assert.Check(t, is.Nil(decoded.Failed), "the old field is migrated away")
	results := decoded.logoutResults()
	assert.Check(t, is.Equal(ParticipantLogoutFailed, resultFor(t, results, "https://failed.example.com/metadata").Status))
	var unconfirmed int
	for _, result := range results {
		if result.Status == ParticipantLogoutUnconfirmed {
			unconfirmed++
		}
	}
	assert.Check(t, is.Equal(2, unconfirmed))
	assert.Check(t, decoded.partial())

	// Re-encoding and re-decoding does not duplicate the migrated results.
	reencoded, err := test.IDP.encodeLogoutState(decoded)
	assert.NilError(t, err)
	redecoded, err := test.IDP.decodeLogoutState(reencoded)
	assert.NilError(t, err)
	assert.Check(t, is.Len(redecoded.logoutResults(), len(results)))
}

// A state whose participants all complete is not partial, even after an
// earlier-version field migration adds nothing.
func TestLogoutStatePartialRequiresNonCompletion(t *testing.T) {
	state := &logoutState{
		Results: []logoutParticipantResult{
			{ServiceProviderID: "https://a.example.com", Status: ParticipantLogoutCompleted, Binding: HTTPRedirectBinding},
			{ServiceProviderID: "https://b.example.com", Status: ParticipantLogoutCompleted, Binding: SOAPBinding},
		},
	}
	assert.Check(t, !state.partial())

	state.result(SessionParticipant{ServiceProviderID: "https://a.example.com"}, ParticipantLogoutFailed, HTTPRedirectBinding)
	assert.Check(t, state.partial())
	// One result per participant, replaced rather than duplicated.
	assert.Check(t, is.Len(state.Results, 2))
	assert.Check(t, is.Equal(ParticipantLogoutFailed, state.Results[0].Status))

	// A record of a participant is replaced when its back-channel attempt
	// is followed by a front-channel answer.
	state.result(SessionParticipant{ServiceProviderID: "https://a.example.com"}, ParticipantLogoutCompleted, HTTPPostBinding)
	assert.Check(t, !state.partial())
	assert.Check(t, is.Len(state.Results, 2))
	assert.Check(t, is.Equal(HTTPPostBinding, state.Results[0].Binding))
}

package saml

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

// recordingSessionProvider is a trackingSessionProvider that also
// implements LogoutResultRecorder, keeping the results it is given.
type recordingSessionProvider struct {
	*trackingSessionProvider
	results   []ParticipantLogoutResult
	recordErr error
	calls     int
}

func (p *recordingSessionProvider) RecordLogoutResults(_ *http.Request, results []ParticipantLogoutResult) error {
	p.calls++
	p.results = append(p.results, results...)
	return p.recordErr
}

func newRecordingPropagationTest(t *testing.T) (*propagationTest, *recordingSessionProvider) {
	pt := newPropagationTest(t)
	recorder := &recordingSessionProvider{trackingSessionProvider: pt.sessions}
	pt.idp.SessionProvider = recorder
	return pt, recorder
}

// resultFor returns the recorded result for the participant with the given
// entity ID, or nil.
func resultFor(t *testing.T, results []ParticipantLogoutResult, entityID string) ParticipantLogoutResult {
	t.Helper()
	for _, result := range results {
		if result.Participant.ServiceProviderID == entityID {
			return result
		}
	}
	t.Fatalf("no result for %s in %+v", entityID, results)
	return ParticipantLogoutResult{}
}

// A fully successful IdP-initiated logout records a Completed result, with
// the binding used, for every participant, exactly once.
func TestLogoutResultsAllCompleted(t *testing.T) {
	pt, recorder := newRecordingPropagationTest(t)
	pt.login(t, pt.sps...)

	w := pt.run(t, pt.startLogout(propagationReturnURL))
	assert.Check(t, is.Equal(http.StatusFound, w.Code))
	assert.Check(t, is.Equal(propagationReturnURL, w.Header().Get("Location")))

	assert.Check(t, is.Equal(1, recorder.calls), "results are recorded once")
	assert.Check(t, is.Len(recorder.results, len(pt.sps)))
	for _, sp := range pt.sps {
		result := resultFor(t, recorder.results, sp.MetadataURL.String())
		assert.Check(t, is.Equal(ParticipantLogoutCompleted, result.Status), sp.MetadataURL.String())
		assert.Check(t, result.Binding == HTTPRedirectBinding || result.Binding == HTTPPostBinding)
	}
}

// A participant that answers with an error status is Failed, while the
// others that answered still complete: one bad participant does not stop
// the logout.
func TestLogoutResultsOneFailedOthersComplete(t *testing.T) {
	pt, recorder := newRecordingPropagationTest(t)
	pt.login(t, pt.sps...)
	pt.status[pt.sps[1].MetadataURL.String()] = StatusResponder

	w := pt.run(t, pt.startLogout(""))
	assert.Check(t, is.Equal(http.StatusOK, w.Code))

	results := recorder.results
	assert.Check(t, is.Len(results, len(pt.sps)))
	assert.Check(t, is.Equal(ParticipantLogoutFailed, resultFor(t, results, pt.sps[1].MetadataURL.String()).Status))
	for i, sp := range pt.sps {
		if i == 1 {
			continue
		}
		assert.Check(t, is.Equal(ParticipantLogoutCompleted, resultFor(t, results, sp.MetadataURL.String()).Status), sp.MetadataURL.String())
	}
}

// A participant whose authenticated answer carries PartialLogout is Partial,
// not Failed or Completed, and the initiator is answered PartialLogout.
func TestLogoutResultsPartialIsDistinct(t *testing.T) {
	pt, recorder := newRecordingPropagationTest(t)
	pt.login(t, pt.sps...)
	partialSP := pt.sps[0]
	// An authenticated Success answer carrying the second-level
	// PartialLogout: the named session ended, but not every one.
	pt.answer[partialSP.MetadataURL.String()] = func(t *testing.T, sp *ServiceProvider, req *LogoutRequest) *http.Request {
		t.Helper()
		resp := sp.makeUnsignedLogoutResponse(sp.GetSLOBindingLocation(sp.LogoutBindings[0]), req.ID)
		resp.Status.StatusCode.StatusCode = &StatusCode{Value: StatusPartialLogout}
		return spSendLogoutResponse(t, sp, resp, sp.LogoutBindings[0])
	}

	initiator := pt.sps[2]
	logoutRequest, err := initiator.MakeLogoutRequest(pt.idp.LogoutURL.String(), "alice@example.com", WithSessionIndex("idp-session-index"))
	assert.NilError(t, err)
	u, err := initiator.RedirectLogoutRequestURL(logoutRequest, "")
	assert.NilError(t, err)

	w := pt.run(t, pt.serveIDP(httptest.NewRequest(http.MethodGet, u.String(), nil)))
	resp, err := initiator.ParseLogoutResponse(next(t, w), []string{logoutRequest.ID})
	assert.NilError(t, err)
	assert.Assert(t, resp.Status.StatusCode.StatusCode != nil)
	assert.Check(t, is.Equal(StatusPartialLogout, resp.Status.StatusCode.StatusCode.Value))

	partial := resultFor(t, recorder.results, partialSP.MetadataURL.String())
	assert.Check(t, is.Equal(ParticipantLogoutPartial, partial.Status))
	assert.Check(t, is.Equal(HTTPRedirectBinding, partial.Binding))
}

// A participant that cannot be reached (its metadata lists no logout
// endpoint) is Unconfirmed, distinct from one that answered with an error.
func TestLogoutResultsUnreachableIsUnconfirmed(t *testing.T) {
	pt, recorder := newRecordingPropagationTest(t)
	pt.login(t, pt.sps...)
	// sp1 no longer lists a SingleLogoutService.
	pt.sps[0].LogoutBindings = nil
	// sp2 answers with an error status: a protocol failure.
	pt.status[pt.sps[1].MetadataURL.String()] = StatusRequester

	w := pt.run(t, pt.startLogout(""))
	assert.Check(t, is.Equal(http.StatusOK, w.Code))

	results := recorder.results
	assert.Check(t, is.Equal(ParticipantLogoutUnconfirmed, resultFor(t, results, pt.sps[0].MetadataURL.String()).Status))
	failed := resultFor(t, results, pt.sps[1].MetadataURL.String())
	assert.Check(t, is.Equal(ParticipantLogoutFailed, failed.Status))
	assert.Check(t, is.Equal(ParticipantLogoutCompleted, resultFor(t, results, pt.sps[2].MetadataURL.String()).Status))

	// The page names the failed and unconfirmed participants, not the
	// completed one.
	assert.Check(t, is.Contains(w.Body.String(), pt.sps[0].MetadataURL.String()))
	assert.Check(t, is.Contains(w.Body.String(), pt.sps[1].MetadataURL.String()))
	assert.Check(t, !strings.Contains(w.Body.String(), pt.sps[2].MetadataURL.String()))
}

// A LogoutResponse that fails authentication produces no result until a
// genuine answer arrives: the logout stays where it was on the bad answer,
// and the real answer records the participant.
func TestLogoutResultsUnauthenticatedAnswerRecordsNothing(t *testing.T) {
	pt, recorder := newRecordingPropagationTest(t)
	pt.login(t, pt.sps[0], pt.sps[1])
	w := pt.startLogout("")
	pt.keepCookies(w)

	r := next(t, w)
	sp := pt.spForURL(r.URL)
	req, err := sp.ValidateLogoutRequest(r)
	assert.NilError(t, err)

	// An unsigned answer is rejected and leaves the logout in place.
	unsigned := *sp
	unsigned.SignatureMethod = ""
	bad := spLogoutResponse(t, &unsigned, req.ID, StatusSuccess, HTTPRedirectBinding)
	rejected := pt.serveIDP(bad)
	assert.Check(t, is.Equal(http.StatusBadRequest, rejected.Code))
	assert.Check(t, is.Equal(0, recorder.calls), "no result is recorded for an unauthenticated answer")

	// The genuine answer completes the participant and the logout proceeds.
	w = pt.serveIDP(spLogoutResponse(t, sp, req.ID, StatusSuccess, HTTPRedirectBinding))
	assert.Check(t, is.Equal(0, recorder.calls), "results are recorded only when the whole logout finishes")
	w = pt.run(t, w)
	assert.Check(t, is.Equal(http.StatusOK, w.Code))
	assert.Check(t, is.Equal(1, recorder.calls))
	assert.Check(t, is.Len(recorder.results, 2))
	for _, result := range recorder.results {
		assert.Check(t, is.Equal(ParticipantLogoutCompleted, result.Status))
	}
}

// A back-channel failure that the participant authenticated (an error
// status) is Failed, while one where no answer could be obtained (the
// server is gone) is Unconfirmed.
func TestLogoutResultsSOAPFailureKinds(t *testing.T) {
	t.Run("authenticated error status", func(t *testing.T) {
		pt, recorder := newRecordingPropagationTest(t)
		soapSP := pt.addSOAPParticipant(t)
		soapSP.respond = func(sp *ServiceProvider, req *LogoutRequest) []byte {
			return soapLogoutResponseBody(sp, req.ID, StatusResponder, nil)
		}
		pt.login(t, soapSP.sp)

		w := pt.startLogout("")
		assert.Check(t, is.Equal(http.StatusOK, w.Code))
		result := resultFor(t, recorder.results, soapSP.sp.MetadataURL.String())
		assert.Check(t, is.Equal(ParticipantLogoutFailed, result.Status))
		assert.Check(t, is.Equal(SOAPBinding, result.Binding))
	})
	t.Run("unreachable server", func(t *testing.T) {
		pt, recorder := newRecordingPropagationTest(t)
		soapSP := pt.addSOAPParticipant(t)
		pt.login(t, soapSP.sp)
		soapSP.server.Close()

		w := pt.startLogout("")
		assert.Check(t, is.Equal(http.StatusOK, w.Code))
		result := resultFor(t, recorder.results, soapSP.sp.MetadataURL.String())
		assert.Check(t, is.Equal(ParticipantLogoutUnconfirmed, result.Status))
	})
	t.Run("successful back channel", func(t *testing.T) {
		pt, recorder := newRecordingPropagationTest(t)
		soapSP := pt.addSOAPParticipant(t)
		pt.login(t, soapSP.sp)

		w := pt.startLogout("")
		assert.Check(t, is.Equal(http.StatusOK, w.Code))
		result := resultFor(t, recorder.results, soapSP.sp.MetadataURL.String())
		assert.Check(t, is.Equal(ParticipantLogoutCompleted, result.Status))
		assert.Check(t, is.Equal(SOAPBinding, result.Binding))
	})
}

// A back-channel failure followed by a successful front-channel answer is
// one result for the participant, Completed, over the front channel.
func TestLogoutResultsBackChannelThenFrontChannelOneResult(t *testing.T) {
	pt, recorder := newRecordingPropagationTest(t)
	soapSP := pt.addSOAPParticipant(t, HTTPRedirectBinding)
	soapSP.respond = func(sp *ServiceProvider, req *LogoutRequest) []byte {
		return soapLogoutResponseBody(sp, req.ID, StatusResponder, nil)
	}
	pt.login(t, soapSP.sp)

	w := pt.startLogout(propagationReturnURL)
	assert.Check(t, is.Equal(http.StatusFound, w.Code), "the browser falls back to the front channel")
	w = pt.run(t, w)
	assert.Check(t, is.Equal(propagationReturnURL, w.Header().Get("Location")))

	var matches []ParticipantLogoutResult
	for _, result := range recorder.results {
		if result.Participant.ServiceProviderID == soapSP.sp.MetadataURL.String() {
			matches = append(matches, result)
		}
	}
	assert.Check(t, is.Len(matches, 1), "the two bindings are one logout, hence one result")
	assert.Check(t, is.Equal(ParticipantLogoutCompleted, matches[0].Status))
	assert.Check(t, is.Equal(HTTPRedirectBinding, matches[0].Binding))
}

// A SessionProvider without LogoutResultRecorder and a recorder that errors
// both leave the protocol behavior unchanged.
func TestLogoutResultsWithoutRecorderOrWithError(t *testing.T) {
	t.Run("no recorder", func(t *testing.T) {
		pt := newPropagationTest(t)
		pt.login(t, pt.sps...)
		w := pt.run(t, pt.startLogout(propagationReturnURL))
		assert.Check(t, is.Equal(propagationReturnURL, w.Header().Get("Location")))
	})
	t.Run("recorder errors", func(t *testing.T) {
		pt, recorder := newRecordingPropagationTest(t)
		recorder.recordErr = errors.New("store unavailable")
		pt.login(t, pt.sps...)
		w := pt.run(t, pt.startLogout(propagationReturnURL))
		assert.Check(t, is.Equal(propagationReturnURL, w.Header().Get("Location")))
		assert.Check(t, is.Equal(1, recorder.calls))
	})
}

// The results handed to the recorder for an SP-initiated logout cover every
// other participant, and the initiator's answer status agrees with them.
func TestLogoutResultsSPInitiated(t *testing.T) {
	pt, recorder := newRecordingPropagationTest(t)
	pt.login(t, pt.sps...)
	pt.status[pt.sps[2].MetadataURL.String()] = StatusRequester

	initiator := pt.sps[0]
	logoutRequest, err := initiator.MakeLogoutRequest(pt.idp.LogoutURL.String(), "alice@example.com", WithSessionIndex("idp-session-index"))
	assert.NilError(t, err)
	u, err := initiator.RedirectLogoutRequestURL(logoutRequest, "")
	assert.NilError(t, err)

	w := pt.run(t, pt.serveIDP(httptest.NewRequest(http.MethodGet, u.String(), nil)))
	resp, err := initiator.ParseLogoutResponse(next(t, w), []string{logoutRequest.ID})
	assert.NilError(t, err)
	assert.Assert(t, resp.Status.StatusCode.StatusCode != nil)
	assert.Check(t, is.Equal(StatusPartialLogout, resp.Status.StatusCode.StatusCode.Value))

	// The initiator itself is not a participant of the propagated logout.
	for _, result := range recorder.results {
		assert.Check(t, result.Participant.ServiceProviderID != initiator.MetadataURL.String())
	}
	assert.Check(t, is.Len(recorder.results, 2))
	assert.Check(t, is.Equal(ParticipantLogoutFailed, resultFor(t, recorder.results, pt.sps[2].MetadataURL.String()).Status))
	assert.Check(t, is.Equal(ParticipantLogoutCompleted, resultFor(t, recorder.results, pt.sps[1].MetadataURL.String()).Status))
}

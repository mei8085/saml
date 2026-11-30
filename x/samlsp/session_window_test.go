package samlsp_test

import (
	"errors"
	"testing"
	"time"

	"github.com/crewjam/saml"
	"github.com/crewjam/saml/x/samlsp"
)

// windowMaker makes the assertions of saml.DefaultAssertionMaker with the
// given session and conditions bounds, so a test can pin every time the
// session window explains. Times are offsets from the moment the maker
// runs, so the tests need no fixed clock.
type windowMaker struct {
	sessionEnd      time.Duration // SessionNotOnOrAfter after now; zero omits it
	conditionsEnd   time.Duration // Conditions NotOnOrAfter after now; zero leaves the default
	confirmationEnd time.Duration // bearer SubjectConfirmationData NotOnOrAfter after now; zero leaves the default
	confirmations   []saml.SubjectConfirmation
}

func (m windowMaker) MakeAssertion(req *saml.IdpAuthnRequest, session *saml.Session) error {
	if err := (saml.DefaultAssertionMaker{}).MakeAssertion(req, session); err != nil {
		return err
	}
	now := req.Now
	if m.sessionEnd != 0 {
		end := now.Add(m.sessionEnd)
		for i := range req.Assertion.AuthnStatements {
			req.Assertion.AuthnStatements[i].SessionNotOnOrAfter = &end
		}
	}
	if m.conditionsEnd != 0 {
		req.Assertion.Conditions.NotOnOrAfter = now.Add(m.conditionsEnd)
	}
	if m.confirmationEnd != 0 {
		for _, sc := range req.Assertion.Subject.SubjectConfirmations {
			if sc.Method == "urn:oasis:names:tc:SAML:2.0:cm:bearer" && sc.SubjectConfirmationData != nil {
				sc.SubjectConfirmationData.NotOnOrAfter = now.Add(m.confirmationEnd)
			}
		}
	}
	if m.confirmations != nil {
		req.Assertion.Subject.SubjectConfirmations = m.confirmations
	}
	return nil
}

// limit returns the SessionLimit of w whose Source is source.
func limit(t *testing.T, w samlsp.SessionWindow, source samlsp.SessionLimitSource) (samlsp.SessionLimit, bool) {
	t.Helper()
	for _, l := range w.Limits {
		if l.Source == source {
			return l, true
		}
	}
	return samlsp.SessionLimit{}, false
}

// earliestEffective is the earliest EffectiveAt of the limits of w.
func earliestEffective(w samlsp.SessionWindow) time.Time {
	var end time.Time
	for _, l := range w.Limits {
		if end.IsZero() || l.EffectiveAt.Before(end) {
			end = l.EffectiveAt
		}
	}
	return end
}

// A ParseResponse that succeeds explains a window from the acceptance time
// to the earliest effective bound, naming each claim.
func TestSessionWindowBounds(t *testing.T) {
	ti := newTestIDP(t)
	ti.idp.AssertionMaker = windowMaker{sessionEnd: 2 * time.Hour, conditionsEnd: 30 * time.Minute}

	cfg := newTestConfig(t, ti)
	before := time.Now()
	msg, err := cfg.AuthnRequest(t.Context(), "s")
	if err != nil {
		t.Fatal(err)
	}
	a, err := cfg.ParseResponse(t.Context(), login(t, ti, msg), samlsp.WithRequestID(msg.ID))
	if err != nil {
		t.Fatalf("ParseResponse: %v (%v)", err, errors.Unwrap(err))
	}
	after := time.Now()

	w := a.SessionWindow()
	if w.From.Before(before) || w.From.After(after) {
		t.Errorf("From = %s, want the acceptance time between %s and %s", w.From, before, after)
	}
	skew := saml.MaxClockSkew
	// End is the earliest of the effective bounds, however many apply.
	if !w.End.Equal(earliestEffective(w)) {
		t.Errorf("End = %s, want the earliest bound %s", w.End, earliestEffective(w))
	}
	if len(w.Limits) != 4 {
		t.Fatalf("Limits = %d entries: %+v, want 4", len(w.Limits), w.Limits)
	}
	// Fixed order: IssueInstant, Conditions, SubjectConfirmationData, AuthnStatement.
	wantOrder := []samlsp.SessionLimitSource{
		samlsp.LimitIssueInstant, samlsp.LimitConditions,
		samlsp.LimitSubjectConfirmation, samlsp.LimitSession,
	}
	for i, want := range wantOrder {
		if got := w.Limits[i].Source; got != want {
			t.Errorf("Limits[%d].Source = %q, want %q", i, got, want)
		}
	}

	issue, ok := limit(t, w, samlsp.LimitIssueInstant)
	if !ok {
		t.Fatal("no IssueInstant limit")
	}
	if !issue.EffectiveAt.Equal(a.Raw.IssueInstant.Add(saml.MaxIssueDelay)) || issue.ClockSkew != 0 {
		t.Errorf("IssueInstant limit = %+v, want IssueInstant + MaxIssueDelay with no skew", issue)
	}

	conditions, ok := limit(t, w, samlsp.LimitConditions)
	if !ok {
		t.Fatal("no Conditions limit")
	}
	if !conditions.Time.Equal(a.NotOnOrAfter) || conditions.ClockSkew != skew ||
		!conditions.EffectiveAt.Equal(a.NotOnOrAfter.Add(skew)) {
		t.Errorf("Conditions limit = %+v", conditions)
	}

	session, ok := limit(t, w, samlsp.LimitSession)
	if !ok {
		t.Fatal("no AuthnStatement limit")
	}
	if !session.Time.Equal(a.SessionNotOnOrAfter) || !session.EffectiveAt.Equal(a.SessionNotOnOrAfter.Add(skew)) {
		t.Errorf("AuthnStatement limit = %+v", session)
	}

	confirmation, ok := limit(t, w, samlsp.LimitSubjectConfirmation)
	if !ok {
		t.Fatal("no SubjectConfirmationData limit")
	}
	if confirmation.Time.IsZero() || !confirmation.EffectiveAt.Equal(confirmation.Time.Add(skew)) {
		t.Errorf("SubjectConfirmationData limit = %+v", confirmation)
	}
}

// A Conditions NotOnOrAfter is reported with the skew applied, and End is
// never later than it: the Conditions bound shortens whatever the other
// bounds allow.
func TestSessionWindowConditionsEndDecides(t *testing.T) {
	ti := newTestIDP(t)
	ti.idp.AssertionMaker = windowMaker{
		sessionEnd:      2 * time.Hour,
		conditionsEnd:   2 * time.Minute,
		confirmationEnd: 2 * time.Hour,
	}
	cfg := newTestConfig(t, ti)
	msg, err := cfg.AuthnRequest(t.Context(), "s")
	if err != nil {
		t.Fatal(err)
	}
	a, err := cfg.ParseResponse(t.Context(), login(t, ti, msg), samlsp.WithRequestID(msg.ID))
	if err != nil {
		t.Fatalf("ParseResponse: %v (%v)", err, errors.Unwrap(err))
	}
	w := a.SessionWindow()
	conditions, ok := limit(t, w, samlsp.LimitConditions)
	if !ok {
		t.Fatal("no Conditions limit")
	}
	if !conditions.EffectiveAt.Equal(a.NotOnOrAfter.Add(saml.MaxClockSkew)) {
		t.Errorf("Conditions EffectiveAt = %s, want %s", conditions.EffectiveAt, a.NotOnOrAfter.Add(saml.MaxClockSkew))
	}
	if w.End.After(conditions.EffectiveAt) {
		t.Errorf("End = %s, no later than the Conditions bound %s", w.End, conditions.EffectiveAt)
	}
	if !w.End.Equal(earliestEffective(w)) {
		t.Errorf("End = %s, want the earliest bound %s", w.End, earliestEffective(w))
	}
}

// SessionNotOnOrAfter is reported with the skew applied and shortens the
// window when it is the earliest bound.
func TestSessionWindowSessionEndDecides(t *testing.T) {
	ti := newTestIDP(t)
	ti.idp.AssertionMaker = windowMaker{
		sessionEnd:      30 * time.Second,
		confirmationEnd: 2 * time.Hour,
	}

	cfg := newTestConfig(t, ti)
	msg, err := cfg.AuthnRequest(t.Context(), "s")
	if err != nil {
		t.Fatal(err)
	}
	a, err := cfg.ParseResponse(t.Context(), login(t, ti, msg), samlsp.WithRequestID(msg.ID))
	if err != nil {
		t.Fatalf("ParseResponse: %v (%v)", err, errors.Unwrap(err))
	}
	w := a.SessionWindow()
	session, ok := limit(t, w, samlsp.LimitSession)
	if !ok {
		t.Fatal("no AuthnStatement limit")
	}
	if !session.EffectiveAt.Equal(a.SessionNotOnOrAfter.Add(saml.MaxClockSkew)) {
		t.Errorf("AuthnStatement EffectiveAt = %s, want %s", session.EffectiveAt, a.SessionNotOnOrAfter.Add(saml.MaxClockSkew))
	}
	if w.End.After(session.EffectiveAt) {
		t.Errorf("End = %s, no later than the SessionNotOnOrAfter bound %s", w.End, session.EffectiveAt)
	}
	if !w.End.Equal(earliestEffective(w)) {
		t.Errorf("End = %s, want the earliest bound %s", w.End, earliestEffective(w))
	}
}

// WithClockSkew moves every NotOnOrAfter bound, and only those: the
// IssueInstant bound is MaxIssueDelay without an added skew.
func TestSessionWindowUsesConfiguredSkewAndDelay(t *testing.T) {
	const skew = 7 * time.Minute
	const delay = 5 * time.Minute
	ti := newTestIDP(t)
	ti.idp.AssertionMaker = windowMaker{sessionEnd: 20 * time.Minute, conditionsEnd: 20 * time.Minute}

	cfg := newTestConfig(t, ti, samlsp.WithClockSkew(skew), samlsp.WithMaxIssueDelay(delay))
	msg, err := cfg.AuthnRequest(t.Context(), "s")
	if err != nil {
		t.Fatal(err)
	}
	a, err := cfg.ParseResponse(t.Context(), login(t, ti, msg), samlsp.WithRequestID(msg.ID))
	if err != nil {
		t.Fatalf("ParseResponse: %v (%v)", err, errors.Unwrap(err))
	}
	w := a.SessionWindow()
	for _, l := range w.Limits {
		switch l.Source {
		case samlsp.LimitIssueInstant:
			if l.ClockSkew != 0 || !l.EffectiveAt.Equal(a.Raw.IssueInstant.Add(delay)) {
				t.Errorf("IssueInstant limit = %+v, want +%s no skew", l, delay)
			}
		default:
			if l.ClockSkew != skew || !l.EffectiveAt.Equal(l.Time.Add(skew)) {
				t.Errorf("%s limit = %+v, want skew %s", l.Source, l, skew)
			}
		}
	}
}

// With several bearer confirmations, the one that actually passed bounds
// the window: a confirmation for another recipient, which package saml
// does not accept, sets no bound.
func TestSessionWindowUsesAcceptedConfirmation(t *testing.T) {
	ti := newTestIDP(t)
	cfg := newTestConfig(t, ti)
	msg, err := cfg.AuthnRequest(t.Context(), "s")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	acceptedEnd := now.Add(time.Hour).Round(time.Millisecond)
	rejectedEnd := now.Add(time.Minute).Round(time.Millisecond)
	// The rejected confirmation names the same request but another
	// recipient, so package saml accepts the second one.
	ti.idp.AssertionMaker = windowMaker{confirmations: []saml.SubjectConfirmation{
		{
			Method: "urn:oasis:names:tc:SAML:2.0:cm:bearer",
			SubjectConfirmationData: &saml.SubjectConfirmationData{
				Recipient:    "https://other.example.com/acs",
				InResponseTo: msg.ID,
				NotOnOrAfter: rejectedEnd,
			},
		},
		{
			Method: "urn:oasis:names:tc:SAML:2.0:cm:bearer",
			SubjectConfirmationData: &saml.SubjectConfirmationData{
				Recipient:    spACSURL,
				InResponseTo: msg.ID,
				NotOnOrAfter: acceptedEnd,
			},
		},
	}}
	a, err := cfg.ParseResponse(t.Context(), login(t, ti, msg), samlsp.WithRequestID(msg.ID))
	if err != nil {
		t.Fatalf("ParseResponse: %v (%v)", err, errors.Unwrap(err))
	}
	w := a.SessionWindow()
	confirmation, ok := limit(t, w, samlsp.LimitSubjectConfirmation)
	if !ok {
		t.Fatal("no SubjectConfirmationData limit")
	}
	if !confirmation.Time.Equal(acceptedEnd) {
		t.Errorf("confirmation bound = %s, want the accepted confirmation's %s", confirmation.Time, acceptedEnd)
	}
}

// A non-bearer confirmation is not checked and bounds nothing; the window
// still carries the accepted bearer confirmation's bound.
func TestSessionWindowIgnoresNonBearerConfirmation(t *testing.T) {
	ti := newTestIDP(t)
	ti.idp.AssertionMaker = windowMaker{}
	cfg := newTestConfig(t, ti)
	msg, err := cfg.AuthnRequest(t.Context(), "s")
	if err != nil {
		t.Fatal(err)
	}
	a, err := cfg.ParseResponse(t.Context(), login(t, ti, msg), samlsp.WithRequestID(msg.ID))
	if err != nil {
		t.Fatalf("ParseResponse: %v (%v)", err, errors.Unwrap(err))
	}
	// Add a holder-of-key confirmation by hand, as an IdP that sends more
	// than one method would; it must not appear in the explanation.
	holderEnd := time.Now().Add(time.Minute)
	a.Raw.Subject.SubjectConfirmations = append(a.Raw.Subject.SubjectConfirmations, saml.SubjectConfirmation{
		Method:                  "urn:oasis:names:tc:SAML:2.0:cm:holder-of-key",
		SubjectConfirmationData: &saml.SubjectConfirmationData{NotOnOrAfter: holderEnd},
	})
	w := a.SessionWindow()
	confirmation, ok := limit(t, w, samlsp.LimitSubjectConfirmation)
	if !ok {
		t.Fatal("the accepted bearer confirmation still bounds the window")
	}
	if confirmation.Time.Equal(holderEnd) {
		t.Errorf("a holder-of-key confirmation set the bound: %+v", confirmation)
	}
}

// An assertion without a SessionNotOnOrAfter has no AuthnStatement bound,
// and the window ends at the earliest of the bounds it does carry.
func TestSessionWindowWithoutSessionEnd(t *testing.T) {
	ti := newTestIDP(t)
	ti.idp.AssertionMaker = windowMaker{} // the default maker sets no SessionNotOnOrAfter
	cfg := newTestConfig(t, ti)
	msg, err := cfg.AuthnRequest(t.Context(), "s")
	if err != nil {
		t.Fatal(err)
	}
	a, err := cfg.ParseResponse(t.Context(), login(t, ti, msg), samlsp.WithRequestID(msg.ID))
	if err != nil {
		t.Fatalf("ParseResponse: %v (%v)", err, errors.Unwrap(err))
	}
	w := a.SessionWindow()
	if _, ok := limit(t, w, samlsp.LimitSession); ok {
		t.Error("an assertion without SessionNotOnOrAfter produced an AuthnStatement limit")
	}
	if !a.SessionNotOnOrAfter.IsZero() {
		t.Errorf("SessionNotOnOrAfter = %s, want zero", a.SessionNotOnOrAfter)
	}
	// Conditions and the bearer confirmation remain.
	for _, source := range []samlsp.SessionLimitSource{samlsp.LimitConditions, samlsp.LimitSubjectConfirmation} {
		if _, ok := limit(t, w, source); !ok {
			t.Errorf("no %s limit", source)
		}
	}
	if w.End.IsZero() {
		t.Error("End is zero: the Conditions or confirmation should bound the window")
	}
}

// idpInitiatedMaker makes an assertion whose bearer confirmation names no
// request, as a genuinely IdP-initiated response carries.
type idpInitiatedMaker struct{}

func (idpInitiatedMaker) MakeAssertion(req *saml.IdpAuthnRequest, session *saml.Session) error {
	if err := (saml.DefaultAssertionMaker{}).MakeAssertion(req, session); err != nil {
		return err
	}
	for _, sc := range req.Assertion.Subject.SubjectConfirmations {
		if sc.SubjectConfirmationData != nil {
			sc.SubjectConfirmationData.InResponseTo = ""
		}
	}
	return nil
}

// An unsolicited (IdP-initiated) response has no request for the
// confirmation to name, but the bearer confirmation that package saml
// accepted still bounds the window.
func TestSessionWindowUnsolicited(t *testing.T) {
	ti := newTestIDP(t)
	ti.idp.AssertionMaker = idpInitiatedMaker{}
	cfg := newTestConfig(t, ti)
	msg, err := cfg.AuthnRequest(t.Context(), "s")
	if err != nil {
		t.Fatal(err)
	}
	a, err := cfg.ParseResponse(t.Context(), login(t, ti, msg), samlsp.AllowUnsolicited,
		samlsp.WithServiceProvider(func(sp *saml.ServiceProvider) {
			// An empty InResponseTo on an IdP-initiated assertion is
			// accepted through the same hook TestAssertionInResponseTo uses.
			sp.ValidateRequestID = func(saml.Response, []string) error { return nil }
		}))
	if err != nil {
		t.Fatalf("ParseResponse: %v (%v)", err, errors.Unwrap(err))
	}
	if a.InResponseTo != "" {
		t.Errorf("InResponseTo = %q, want empty for an IdP-initiated response", a.InResponseTo)
	}
	w := a.SessionWindow()
	if w.From.IsZero() {
		t.Error("From is zero for an unsolicited response")
	}
	if _, ok := limit(t, w, samlsp.LimitSubjectConfirmation); !ok {
		t.Error("the accepted bearer confirmation of an unsolicited response set no bound")
	}
	if !w.End.Equal(earliestEffective(w)) {
		t.Errorf("End = %s, want the earliest bound %s", w.End, earliestEffective(w))
	}
}

// A refused response returns no Assertion, so it leaves no session window
// to explain, and the explanation never changes an accepted assertion.
func TestSessionWindowOnlyOnAcceptedAssertion(t *testing.T) {
	ti := newTestIDP(t)
	// A session that has already ended, beyond even the clock skew.
	ti.idp.AssertionMaker = windowMaker{sessionEnd: -saml.MaxClockSkew - time.Hour}
	cfg := newTestConfig(t, ti)
	msg, err := cfg.AuthnRequest(t.Context(), "s")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cfg.ParseResponse(t.Context(), login(t, ti, msg), samlsp.WithRequestID(msg.ID)); !errors.Is(err, saml.ErrExpired) {
		t.Fatalf("ParseResponse = %v, want ErrExpired", err)
	}

	// An explanation never extends a window: calling it twice gives the
	// same answer.
	ti.idp.AssertionMaker = windowMaker{sessionEnd: time.Hour}
	msg, err = cfg.AuthnRequest(t.Context(), "s")
	if err != nil {
		t.Fatal(err)
	}
	a, err := cfg.ParseResponse(t.Context(), login(t, ti, msg), samlsp.WithRequestID(msg.ID))
	if err != nil {
		t.Fatalf("ParseResponse: %v (%v)", err, errors.Unwrap(err))
	}
	first := a.SessionWindow()
	second := a.SessionWindow()
	if len(first.Limits) != len(second.Limits) || !first.End.Equal(second.End) || !first.From.Equal(second.From) {
		t.Errorf("SessionWindow is not stable: %+v != %+v", first, second)
	}
}

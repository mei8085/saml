package samlsp

import (
	"time"

	"github.com/crewjam/saml"
)

// A SessionLimitSource names the element whose NotOnOrAfter, or other
// time bound, sets a SessionLimit.
type SessionLimitSource string

const (
	// LimitIssueInstant is the bound the IssueInstant of the assertion
	// sets: the SP stops accepting an assertion MaxIssueDelay after it was
	// issued, since a message dated too far in the past may have been
	// replayed. It bounds acceptance of the assertion, not the session the
	// assertion establishes.
	LimitIssueInstant SessionLimitSource = "IssueInstant"

	// LimitConditions is the NotOnOrAfter of the assertion's Conditions
	// (saml-core §2.5.1.2): when the assertion itself stops being valid.
	// It says when the assertion can be accepted, not how long a session
	// may last; an SP that keeps the session longer keeps it on its own
	// terms.
	LimitConditions SessionLimitSource = "Conditions"

	// LimitSubjectConfirmation is the NotOnOrAfter of the
	// SubjectConfirmationData of the bearer SubjectConfirmation the SP
	// actually accepted (saml-profiles §4.1.4.3): the time by which the
	// bearer key had to be presented. It bounds acceptance of the
	// assertion, not the session the assertion establishes.
	LimitSubjectConfirmation SessionLimitSource = "SubjectConfirmationData"

	// LimitSession is the earliest SessionNotOnOrAfter of the assertion's
	// AuthnStatements (saml-core §2.7.2): when the IdP asks the SP to end
	// the session the assertion establishes.
	LimitSession SessionLimitSource = "AuthnStatement"
)

// SessionLimit is one bound on the time the session an assertion
// establishes can be used: a time from the assertion, together with the
// clock skew the SP allowed when it accepted the assertion and the moment
// the bound therefore takes effect.
type SessionLimit struct {
	// Source names the element Time comes from: one of the
	// SessionLimitSource values.
	Source SessionLimitSource

	// Time is the bound as the IdP wrote it, without the clock skew.
	// For LimitIssueInstant it is the assertion's IssueInstant; for the
	// others, a NotOnOrAfter or SessionNotOnOrAfter.
	Time time.Time

	// ClockSkew is the leeway the SP allowed when it checked Time: the
	// WithClockSkew of the Config, or saml.MaxClockSkew. It is zero for
	// LimitIssueInstant, whose MaxIssueDelay already allows for clock
	// drift, so EffectiveAt is exactly Time plus MaxIssueDelay.
	ClockSkew time.Duration

	// EffectiveAt is the moment the bound takes effect, as the SP applied
	// it: Time moved later by ClockSkew for a NotOnOrAfter, which is
	// exclusive, or Time plus MaxIssueDelay for the IssueInstant bound,
	// which is inclusive. The session cannot be used at or after it for a
	// NotOnOrAfter bound.
	EffectiveAt time.Time
}

// SessionWindow explains how long the local session that a verified
// assertion establishes can be used, and where the limit comes from.
type SessionWindow struct {
	// From is when the assertion was accepted and the local session
	// started: the SP's clock, WithClock or saml.TimeNow, at the end of
	// ParseResponse.
	From time.Time

	// End is the earliest EffectiveAt of Limits, or the zero time if the
	// assertion sets no bound: an omitted Conditions NotOnOrAfter, no
	// bearer confirmation and no SessionNotOnOrAfter leave only the
	// IssueInstant bound, which ParseResponse's success has already
	// satisfied. The session is usable before End: every NotOnOrAfter is
	// exclusive. An application that ends its session at End matches what
	// the IdP asked; one that keeps it longer than a LimitSession or
	// LimitConditions bound does so on its own terms, since those times
	// concern the IdP's session and the assertion rather than the local
	// session.
	End time.Time

	// Limits are, in a fixed order, the bounds the accepted assertion
	// carries: the IssueInstant bound always, and each of the Conditions,
	// accepted bearer SubjectConfirmationData and earliest
	// SessionNotOnOrAfter that the assertion states. Each names where its
	// time comes from and how the clock skew moved it. The earliest
	// EffectiveAt is End.
	Limits []SessionLimit
}

// sessionWindowSettings carries, from ParseResponse, the time limits the
// SP applied and the bearer SubjectConfirmationData it actually accepted,
// so SessionWindow describes exactly the checks that accepted the
// assertion rather than re-checking them later, when the clock has moved.
type sessionWindowSettings struct {
	skew       time.Duration
	issueDelay time.Duration
	// accepted is the SubjectConfirmationData of the bearer
	// SubjectConfirmation that passed every check, or nil if none was
	// recorded, which only an Assertion ParseResponse did not make has.
	accepted *saml.SubjectConfirmationData
	// acceptedAt is when ParseResponse accepted the assertion, by the SP's
	// clock.
	acceptedAt time.Time
}

// SessionWindow explains how long the local session the assertion
// establishes can be used, and which claim each bound comes from. Call it
// on the Assertion ParseResponse returns: it reflects the subject
// confirmation ParseResponse actually accepted and the clock skew and
// issue delay that ParseResponse applied. An Assertion built another way
// has no accepted confirmation, so its explanation can carry none.
//
// The explanation does not change the assertion or the session: it cannot
// extend a session, and a Response that ParseResponse refuses returns no
// Assertion and so no explanation.
func (a *Assertion) SessionWindow() SessionWindow {
	w := SessionWindow{From: a.acceptedAt}
	add := func(limit SessionLimit) {
		w.Limits = append(w.Limits, limit)
		if limit.EffectiveAt.IsZero() {
			return
		}
		if w.End.IsZero() || limit.EffectiveAt.Before(w.End) {
			w.End = limit.EffectiveAt
		}
	}

	// The IssueInstant always bounds acceptance: MaxIssueDelay after it.
	// MaxIssueDelay already allows for clock drift, so no skew is added.
	add(SessionLimit{
		Source:      LimitIssueInstant,
		Time:        a.Raw.IssueInstant,
		EffectiveAt: a.Raw.IssueInstant.Add(a.issueDelay),
	})

	if !a.NotOnOrAfter.IsZero() {
		add(SessionLimit{
			Source:      LimitConditions,
			Time:        a.NotOnOrAfter,
			ClockSkew:   a.skew,
			EffectiveAt: a.NotOnOrAfter.Add(a.skew),
		})
	}

	// One bearer confirmation is enough to accept the assertion
	// (saml-core §2.4.1), so the confirmation that actually passed is the
	// one that bounds it; confirmations with another Method, or that did
	// not pass, set no bound.
	if a.accepted != nil && !a.accepted.NotOnOrAfter.IsZero() {
		add(SessionLimit{
			Source:      LimitSubjectConfirmation,
			Time:        a.accepted.NotOnOrAfter,
			ClockSkew:   a.skew,
			EffectiveAt: a.accepted.NotOnOrAfter.Add(a.skew),
		})
	}

	if !a.SessionNotOnOrAfter.IsZero() {
		add(SessionLimit{
			Source:      LimitSession,
			Time:        a.SessionNotOnOrAfter,
			ClockSkew:   a.skew,
			EffectiveAt: a.SessionNotOnOrAfter.Add(a.skew),
		})
	}

	return w
}

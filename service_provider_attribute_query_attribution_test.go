package saml

import (
	"errors"
	"testing"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

// The attribution of a result ties every returned attribute back to the
// identity named in the query and the authorization scope under which the
// authority answered.
func TestAttributeQueryResultAttribution(t *testing.T) {
	e := aqSetup(t)
	query := e.aqQuery(t)
	result, err := e.sp.ParseXMLAttributeQueryResponse(e.aqSOAP(t, query, aqOptions{signResponse: true}), query)
	assert.NilError(t, err)

	assert.Check(t, is.DeepEqual(result.Attribution, Attribution{
		QueryID:                 query.ID,
		Subject:                 aqNameID,
		AuthorityEntityID:       spcovIDPEntityID,
		ServiceProviderEntityID: "https://sp.example.com/saml/metadata",
	}))
}

// Every returned attribute keeps its place in the validated assertion and
// statement that carries it, in document order, so the correspondence the
// authority actually stated is preserved rather than flattened.
func TestAttributeQueryResultAttributedAttributes(t *testing.T) {
	const (
		givenNameOID = "urn:oid:2.5.4.42"
		uidOID       = "urn:oid:0.9.2342.19200300.100.1.1"
	)
	e := aqSetup(t)
	query := e.aqQuery(t)

	first := e.aqAssertion(query)
	first.ID = "id-first"
	first.AttributeStatements = []AttributeStatement{
		{Attributes: []Attribute{
			{Name: aqMailOID, NameFormat: aqURINameFormat, Values: []AttributeValue{{Value: "alice@example.com"}}},
			{Name: givenNameOID, NameFormat: aqURINameFormat, Values: []AttributeValue{{Value: "Alice"}}},
		}},
		{Attributes: []Attribute{
			{Name: uidOID, NameFormat: aqURINameFormat, Values: []AttributeValue{{Value: "alice"}}},
		}},
	}
	second := e.aqAssertion(query)
	second.ID = "id-second"
	second.AttributeStatements = []AttributeStatement{{Attributes: []Attribute{{
		Name:       "role",
		NameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:basic",
		Values:     []AttributeValue{{Value: "staff"}},
	}}}}

	response := e.response()
	response.InResponseTo = query.ID
	response.Destination = ""
	el := response.Element()
	el.AddChild(first.Element())
	el.AddChild(e.idpSign(t, second.Element()))
	el = e.idpSign(t, el)

	result, err := e.sp.ParseXMLAttributeQueryResponse(spcovSerialize(t, spcovSOAPEnvelope(el)), query)
	assert.NilError(t, err)

	assert.Assert(t, is.Len(result.Attributes, 4))
	assert.Assert(t, is.Len(result.AttributedAttributes, 4))
	// The flat list and the attributed list carry the same attributes in
	// the same order.
	for i, attributed := range result.AttributedAttributes {
		assert.Check(t, is.DeepEqual(attributed.Attribute, result.Attributes[i]))
	}

	want := []AttributedAttribute{
		{AssertionID: "id-first", StatementIndex: 0, Index: 0},
		{AssertionID: "id-first", StatementIndex: 0, Index: 1},
		{AssertionID: "id-first", StatementIndex: 1, Index: 0},
		{AssertionID: "id-second", StatementIndex: 0, Index: 0},
	}
	for i, attributed := range result.AttributedAttributes {
		assert.Check(t, is.Equal(attributed.AssertionID, want[i].AssertionID))
		assert.Check(t, is.Equal(attributed.StatementIndex, want[i].StatementIndex))
		assert.Check(t, is.Equal(attributed.Index, want[i].Index))
		assert.Check(t, is.Equal(attributed.Name, result.Attributes[i].Name))
	}

	role := result.AttributedAttributeFor("role", "urn:oasis:names:tc:SAML:2.0:attrname-format:basic")
	assert.Assert(t, role != nil)
	assert.Check(t, is.Equal(role.AssertionID, "id-second"))
	assert.Check(t, is.Equal(role.Values[0].Value, "staff"))
	assert.Check(t, result.AttributedAttributeFor("role", aqURINameFormat) == nil,
		"the same Name in another NameFormat is a different attribute")
	assert.Check(t, (*AttributeQueryResult)(nil).AttributedAttributeFor("role", "") == nil)
}

// A Success response that carries no assertion is a legitimate empty
// answer: no error, no attributes, and an empty attribution, rather than a
// failed query.
func TestAttributeQueryResultEmptySuccess(t *testing.T) {
	e := aqSetup(t)
	query := e.aqQuery(t)
	result, err := e.sp.ParseXMLAttributeQueryResponse(
		e.aqSOAP(t, query, aqOptions{signResponse: true, noAssertion: true}), query)
	assert.NilError(t, err)
	assert.Check(t, is.Len(result.Assertions, 0))
	assert.Check(t, is.Len(result.Attributes, 0))
	assert.Check(t, is.Len(result.AttributedAttributes, 0))
	// The subject and scope are still attributed even when nothing was returned.
	assert.Check(t, is.DeepEqual(result.Attribution.Subject, aqNameID))
	assert.Check(t, is.Equal(result.Attribution.AuthorityEntityID, spcovIDPEntityID))
}

// An attribute the query named but the authority did not return is reported
// as AttributeNotReturned on an otherwise successful response. This is not
// an error: the SOAP exchange, signature and status all succeeded.
func TestAttributeQueryResultRequestedNotReturned(t *testing.T) {
	const (
		memberOID = "urn:oid:1.2.840.113556.1.2.102"
		titleOID  = "urn:oid:2.5.4.12"
	)
	e := aqSetup(t)
	query, err := e.sp.MakeAttributeQuery(aqNameID,
		Attribute{Name: aqMailOID, NameFormat: aqURINameFormat},
		Attribute{Name: memberOID, NameFormat: aqURINameFormat},
		Attribute{Name: titleOID, NameFormat: aqURINameFormat},
	)
	assert.NilError(t, err)

	result, err := e.sp.ParseXMLAttributeQueryResponse(e.aqSOAP(t, query, aqOptions{
		signResponse: true,
		assertion: func(a *Assertion) {
			// The authority releases only mail.
			a.AttributeStatements = []AttributeStatement{{Attributes: []Attribute{{
				Name:       aqMailOID,
				NameFormat: aqURINameFormat,
				Values:     []AttributeValue{{Value: "alice@example.com"}},
			}}}}
		},
	}), query)
	assert.NilError(t, err)

	assert.Assert(t, is.Len(result.Requested, 3))
	mailStatus, ok := result.RequestedStatus(aqMailOID, aqURINameFormat)
	assert.Check(t, ok)
	assert.Check(t, is.Equal(mailStatus, AttributeReturned))
	memberStatus, ok := result.RequestedStatus(memberOID, aqURINameFormat)
	assert.Check(t, ok)
	assert.Check(t, is.Equal(memberStatus, AttributeNotReturned))
	_, ok = result.RequestedStatus("urn:oid:not:requested", aqURINameFormat)
	assert.Check(t, !ok, "an attribute the query did not name is not reported")
	_, ok = (*AttributeQueryResult)(nil).RequestedStatus(aqMailOID, aqURINameFormat)
	assert.Check(t, !ok)

	// An attribute the authority returned that the query did not name still
	// has full attribution, even though it is absent from Requested.
	assert.Assert(t, result.AttributedAttributeFor(aqMailOID, aqURINameFormat) != nil)
}

// An attribute named with no AttributeValue is still returned: an empty
// attribute differs from an attribute that is not returned at all
// (saml-core §2.7.3.1).
func TestAttributeQueryResultEmptyAttributeIsReturned(t *testing.T) {
	e := aqSetup(t)
	query := e.aqQuery(t)
	result, err := e.sp.ParseXMLAttributeQueryResponse(e.aqSOAP(t, query, aqOptions{
		signResponse: true,
		assertion: func(a *Assertion) {
			a.AttributeStatements = []AttributeStatement{{Attributes: []Attribute{{
				Name:       aqMailOID,
				NameFormat: aqURINameFormat,
			}}}}
		},
	}), query)
	assert.NilError(t, err)

	status, ok := result.RequestedStatus(aqMailOID, aqURINameFormat)
	assert.Check(t, ok)
	assert.Check(t, is.Equal(status, AttributeReturned))
	assert.Assert(t, is.Len(result.AttributedAttributes, 1))
	assert.Check(t, is.Len(result.AttributedAttributes[0].Values, 0))
}

// A query that names no attributes puts no meaning in absence: Requested is
// nil, and whatever the authority returns is still attributed.
func TestAttributeQueryResultUnrequestedQueryHasNoRequestedMap(t *testing.T) {
	e := aqSetup(t)
	query, err := e.sp.MakeAttributeQuery(aqNameID)
	assert.NilError(t, err)
	result, err := e.sp.ParseXMLAttributeQueryResponse(e.aqSOAP(t, query, aqOptions{signResponse: true}), query)
	assert.NilError(t, err)
	assert.Check(t, result.Requested == nil)
	assert.Assert(t, is.Len(result.AttributedAttributes, 1))
}

// The same Name in two NameFormats names two attributes in two semantic
// spaces; they are tracked separately and never merged or mistaken for one
// another.
func TestAttributeQueryResultNameFormatSpacesKeptSeparate(t *testing.T) {
	const basicFormat = "urn:oasis:names:tc:SAML:2.0:attrname-format:basic"
	e := aqSetup(t)
	query, err := e.sp.MakeAttributeQuery(aqNameID,
		Attribute{Name: "mail", NameFormat: aqURINameFormat},
		Attribute{Name: "mail", NameFormat: basicFormat},
	)
	assert.NilError(t, err)

	result, err := e.sp.ParseXMLAttributeQueryResponse(e.aqSOAP(t, query, aqOptions{
		signResponse: true,
		assertion: func(a *Assertion) {
			a.AttributeStatements = []AttributeStatement{{Attributes: []Attribute{
				{Name: "mail", NameFormat: aqURINameFormat, Values: []AttributeValue{{Value: "alice@uri.example.com"}}},
				{Name: "mail", NameFormat: basicFormat, Values: []AttributeValue{{Value: "alice@basic.example.com"}}},
			}}}
		},
	}), query)
	assert.NilError(t, err)

	assert.Assert(t, is.Len(result.AttributedAttributes, 2))
	assert.Check(t, is.Equal(result.Requested[AttributeName{Name: "mail", NameFormat: aqURINameFormat}], AttributeReturned))
	assert.Check(t, is.Equal(result.Requested[AttributeName{Name: "mail", NameFormat: basicFormat}], AttributeReturned))

	uriMail := result.AttributedAttributeFor("mail", aqURINameFormat)
	basicMail := result.AttributedAttributeFor("mail", basicFormat)
	assert.Assert(t, uriMail != nil && basicMail != nil)
	assert.Check(t, is.Equal(uriMail.Values[0].Value, "alice@uri.example.com"))
	assert.Check(t, is.Equal(basicMail.Values[0].Value, "alice@basic.example.com"))

	// Returning only one space leaves the other honestly NotReturned.
	query2, err := e.sp.MakeAttributeQuery(aqNameID,
		Attribute{Name: "mail", NameFormat: aqURINameFormat},
		Attribute{Name: "mail", NameFormat: basicFormat},
	)
	assert.NilError(t, err)
	result2, err := e.sp.ParseXMLAttributeQueryResponse(e.aqSOAP(t, query2, aqOptions{
		signResponse: true,
		assertion: func(a *Assertion) {
			a.AttributeStatements = []AttributeStatement{{Attributes: []Attribute{{
				Name: "mail", NameFormat: basicFormat, Values: []AttributeValue{{Value: "alice@basic.example.com"}},
			}}}}
		},
	}), query2)
	assert.NilError(t, err)
	assert.Check(t, is.Equal(result2.Requested[AttributeName{Name: "mail", NameFormat: aqURINameFormat}], AttributeNotReturned))
	assert.Check(t, is.Equal(result2.Requested[AttributeName{Name: "mail", NameFormat: basicFormat}], AttributeReturned))
}

// An attribute without a Name belongs to no semantic space and cannot be
// attributed to the queried subject, so the whole response is refused rather
// than content with no attribution being delivered.
func TestAttributeQueryResultRejectsUnattributableAttribute(t *testing.T) {
	e := aqSetup(t)
	query := e.aqQuery(t)
	_, err := e.sp.ParseXMLAttributeQueryResponse(e.aqSOAP(t, query, aqOptions{
		signResponse: true,
		assertion: func(a *Assertion) {
			a.AttributeStatements = []AttributeStatement{{Attributes: []Attribute{
				{Name: aqMailOID, NameFormat: aqURINameFormat, Values: []AttributeValue{{Value: "alice@example.com"}}},
				{NameFormat: aqURINameFormat, Values: []AttributeValue{{Value: "unattributable"}}},
			}}}
		},
	}), query)
	privateErr := spcovPrivateErr(t, err)
	assert.Check(t, errors.Is(privateErr, ErrAttributeNotAttributable), "%v", privateErr)
	assert.Check(t, is.ErrorContains(privateErr, "carries an attribute without a Name"))
}

// A failed query (bad status, bad signature, ...) is an error, never an
// empty success result: the two meanings must not be confused.
func TestAttributeQueryResultFailureIsNotEmptyResult(t *testing.T) {
	t.Run("bad status", func(t *testing.T) {
		e := aqSetup(t)
		query := e.aqQuery(t)
		_, err := e.sp.ParseXMLAttributeQueryResponse(e.aqSOAP(t, query, aqOptions{
			noAssertion: true,
			response: func(r *Response) {
				r.Status = Status{StatusCode: StatusCode{Value: StatusResponder}}
			},
		}), query)
		var badStatus ErrBadStatus
		assert.Assert(t, errors.As(spcovPrivateErr(t, err), &badStatus))
	})
	t.Run("unsigned content", func(t *testing.T) {
		e := aqSetup(t)
		query := e.aqQuery(t)
		_, err := e.sp.ParseXMLAttributeQueryResponse(e.aqSOAP(t, query, aqOptions{}), query)
		assert.Check(t, is.ErrorContains(spcovPrivateErr(t, err), "neither the Response nor its Assertion is signed"))
	})
}

// Only content that passed the SOAP response authentication can be
// attributed: an unsigned assertion injected beside a signed one never
// reaches the result or its attribution.
func TestAttributeQueryResultOnlyAuthenticatedContentAttributed(t *testing.T) {
	e := aqSetup(t)
	query := e.aqQuery(t)
	el := e.aqResponseEl(t, query, aqOptions{signAssertion: true})
	injected := e.aqAssertion(query)
	injected.ID = "id-injected"
	injected.AttributeStatements = []AttributeStatement{{Attributes: []Attribute{{
		Name:       "injected",
		NameFormat: aqURINameFormat,
		Values:     []AttributeValue{{Value: "mallory"}},
	}}}}
	el.AddChild(injected.Element())

	_, err := e.sp.ParseXMLAttributeQueryResponse(spcovSerialize(t, spcovSOAPEnvelope(el)), query)
	assert.Check(t, is.ErrorContains(spcovPrivateErr(t, err),
		"an unsigned Response must contain exactly one Assertion or EncryptedAssertion, not 2"))
}

// The result describes the subject but never authenticates it: the browser
// SSO path still refuses an assertion shaped like an attribute query answer.
func TestAttributeQueryResultNeverStartsSession(t *testing.T) {
	e := aqSetup(t)
	response := e.response()
	assertion := e.assertion()
	assertion.Subject.SubjectConfirmations[0].Method = aqSenderVouches
	response.Assertion = assertion
	buf := spcovSerialize(t, e.idpSign(t, response.Element()))
	_, err := e.sp.ParseXMLResponse(buf, []string{spcovRequestID}, e.sp.AcsURL)
	assert.Check(t, is.ErrorContains(spcovPrivateErr(t, err), "assertion has no bearer SubjectConfirmation"))
}

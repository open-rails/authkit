// Package notify exposes the CRM inbox types to AuthKit producers. AuthKit
// interprets user recipients as canonical account UUIDs.
package notify

import (
	"fmt"

	"github.com/google/uuid"
	crm "github.com/open-rails/user-intelligence/notify"
)

type (
	Audience    = crm.Audience
	Recipient   = crm.Recipient
	Origin      = crm.Origin
	OriginScope = crm.OriginScope
	Visibility  = crm.Visibility
	AppView     = crm.AppView
	Status      = crm.Status
	Input       = crm.Input
	Item        = crm.Item
	ListOptions = crm.ListOptions
	Page        = crm.Page
	Reader      = crm.Reader
	Publisher   = crm.Publisher
	Publication = crm.Publication
	Withdrawal  = crm.Withdrawal
	Mutation    = crm.Mutation
)

const (
	AudienceUser     = crm.AudienceUser
	AudienceOperator = crm.AudienceOperator
	VisibilityTenant = crm.VisibilityTenant
	VisibilityApp    = crm.VisibilityApp
	StatusNotice     = crm.StatusNotice
	StatusOpen       = crm.StatusOpen
	StatusResolved   = crm.StatusResolved
	StatusDismissed  = crm.StatusDismissed
	MaxMutations     = crm.MaxMutations
)

var (
	ErrInvalid         = crm.ErrInvalid
	ErrNotFound        = crm.ErrNotFound
	ErrConflict        = crm.ErrConflict
	ErrRecipientErased = crm.ErrRecipientErased
)

func ValidateRecipient(r Recipient) error { return crm.ValidateRecipient(r) }

func Validate(in Input) (Input, error) { return crm.Validate(in) }

func ValidateMutation(in Mutation) (Mutation, error) { return crm.ValidateMutation(in) }

func ValidatePublication(in Publication) (Publication, error) {
	if err := validateAccountID(in.RecipientID); err != nil {
		return in, err
	}
	return crm.ValidatePublication(in)
}

func ValidateWithdrawal(in Withdrawal) error {
	if err := validateAccountID(in.RecipientID); err != nil {
		return err
	}
	return crm.ValidateWithdrawal(in)
}

func validateAccountID(recipient string) error {
	id, err := uuid.Parse(recipient)
	if err != nil || id == uuid.Nil || id.String() != recipient {
		return fmt.Errorf("%w: canonical account ID required", ErrInvalid)
	}
	return nil
}

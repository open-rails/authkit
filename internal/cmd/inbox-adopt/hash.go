package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/open-rails/authkit/notify"
)

type hashRow struct {
	id, oldAppID  string
	oldVisibility notify.Visibility
	mutation      notify.Mutation
	oldHash       []byte
}

func rehash(ctx context.Context, tx pgx.Tx) error {
	// Bound the amount of receipt data held by the process, even when the old
	// inbox has long payloads or years of history.
	cursor := ""
	for {
		rows, err := tx.Query(ctx, `SELECT id,old_visibility,old_app_id,producer_hash,audience,recipient,
source,source_scope,source_id,source_subject,kind,data,created_at,status,severity,action_requested,
visibility,app_id,producer_revision,withdrawn FROM notify_items_stage
WHERE id>$1 AND producer_revision>0 AND (visibility,app_id) IS DISTINCT FROM (old_visibility,old_app_id)
ORDER BY id LIMIT 256`, cursor)
		if err != nil {
			return err
		}
		batch, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (hashRow, error) {
			var h hashRow
			m := &h.mutation
			err := row.Scan(&h.id, &h.oldVisibility, &h.oldAppID, &h.oldHash, &m.Recipient.Audience, &m.Recipient.ID,
				&m.Origin.System, &m.Origin.Scope, &m.Origin.ID, &m.Origin.Subject, &m.Kind, &m.Data, &m.CreatedAt,
				&m.Status, &m.Severity, &m.ActionRequested, &m.Visibility, &m.AppID, &m.Revision, &m.Withdrawn)
			return h, err
		})
		if err != nil {
			return err
		}
		if len(batch) == 0 {
			return nil
		}
		updates := &pgx.Batch{}
		for _, h := range batch {
			newHash, err := restoredHash(h)
			if err != nil {
				return fmt.Errorf("receipt %q, revision %d: %w", h.id, h.mutation.Revision, err)
			}
			updates.Queue("UPDATE notify_items_stage SET producer_hash=$1 WHERE id=$2", newHash, h.id)
		}
		if err := tx.SendBatch(ctx, updates).Close(); err != nil {
			return err
		}
		cursor = batch[len(batch)-1].id
	}
}

func restoredHash(h hashRow) ([]byte, error) {
	current := h.mutation
	// A workflow transition can change the persisted status after publication.
	// The v1.50 publisher started work items open and general notices empty.
	if current.Status != notify.StatusNotice {
		current.Status = notify.StatusOpen
	}
	old := current
	old.Visibility, old.AppID = h.oldVisibility, h.oldAppID
	legacy, err := producerHash(old)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(legacy, h.oldHash) {
		return nil, fmt.Errorf("stored producer hash cannot be reconstructed from the legacy receipt")
	}
	return producerHash(current)
}

// Match the v1.50 wire digest. Keep the original producer revision and verify
// its stored digest before changing the routing fields in the hashed envelope.
func producerHash(in notify.Mutation) ([]byte, error) {
	in, err := notify.ValidateMutation(in)
	if err != nil {
		return nil, err
	}
	if len(in.Data) != 0 {
		decoder := json.NewDecoder(bytes.NewReader(in.Data))
		decoder.UseNumber()
		var data any
		if err := decoder.Decode(&data); err != nil {
			return nil, err
		}
		in.Data, err = json.Marshal(data)
		if err != nil {
			return nil, err
		}
	}
	wire, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	hash := sha256.Sum256(wire)
	return hash[:], nil
}

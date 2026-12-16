-- 095_external_issuer_accepted_audience.up.sql
-- A workload issuer row's accepted audience. docs/external-issuers.md
-- ("Accepted audience") describes the behaviour; this file only states what
-- the database holds itself.
--
-- accepted_audience is one further aud value a workload assertion verified
-- under the row may carry in place of ZeroID's issuer or token endpoint, for
-- a platform that cannot mint a token for a chosen audience. Empty accepts
-- none. Only a workload row may set one; the CHECK holds that here too.
-- accepted_audience_updated_by and accepted_audience_updated_at say who last
-- changed it, and when: empty and NULL on existing rows until a write sets
-- one. The issuer audit documents carry it beside audiences.
--
-- Numbered 095: 093 and 094 are held by open pull requests.
--
-- LOCK POSTURE. As 075: constant defaults and a nullable column add the
-- columns without a table rewrite. The CHECK constraint is validated in
-- place, which scans external_issuers under its ACCESS EXCLUSIVE lock; the
-- table holds a few rows per account, and the new column is empty on every
-- existing row, so the scan is short and cannot fail. lock_timeout bounds the
-- wait for the lock. A timeout leaves this version dirty: recover by forcing
-- the version before it (`migrate force`) and run it again.
SET LOCAL lock_timeout = '3s';

ALTER TABLE external_issuers
    ADD COLUMN IF NOT EXISTS accepted_audience VARCHAR(512) NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS accepted_audience_updated_by VARCHAR(255) NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS accepted_audience_updated_at TIMESTAMPTZ;

ALTER TABLE external_issuers DROP CONSTRAINT IF EXISTS external_issuers_accepted_audience_check;
ALTER TABLE external_issuers ADD CONSTRAINT external_issuers_accepted_audience_check CHECK (
    accepted_audience = '' OR kind = 'workload'
);

-- As 075, with accepted_audience added to the issuer documents: it widens
-- what the row trusts, as audiences does.
CREATE OR REPLACE FUNCTION create_external_issuer_audit_log()
RETURNS trigger
LANGUAGE plpgsql
AS $BODY$
DECLARE
    rec       RECORD;
    actor     TEXT;
    action    TEXT;
    old_doc   JSONB;
    new_doc   JSONB;
    ident     TEXT := '';
BEGIN
    IF TG_WHEN <> 'AFTER' THEN
        RAISE EXCEPTION 'create_external_issuer_audit_log() may only run as an AFTER trigger';
    END IF;

    IF TG_OP = 'DELETE' THEN
        rec := OLD;
    ELSE
        rec := NEW;
    END IF;

    action := TG_OP;
    IF TG_OP = 'UPDATE' AND NEW.deleted_at IS NOT NULL AND OLD.deleted_at IS NULL THEN
        action := 'DELETE';
    END IF;

    IF TG_TABLE_NAME = 'external_issuers' THEN
        action := action || '_EXTERNAL_ISSUER';
        IF TG_OP <> 'INSERT' THEN
            old_doc := jsonb_build_object(
                'id', OLD.id, 'issuer', OLD.issuer, 'kind', OLD.kind,
                'jwks_uri', OLD.jwks_uri, 'audiences', to_jsonb(OLD.audiences),
                'claim_constraints', OLD.claim_constraints, 'enabled', OLD.enabled,
                'first_contact', OLD.first_contact,
                'first_contact_project_id', OLD.first_contact_project_id,
                'first_contact_owner_user_id', OLD.first_contact_owner_user_id,
                'first_contact_credential_policy_id', OLD.first_contact_credential_policy_id,
                'accepted_audience', OLD.accepted_audience);
        END IF;
        IF TG_OP <> 'DELETE' THEN
            new_doc := jsonb_build_object(
                'id', NEW.id, 'issuer', NEW.issuer, 'kind', NEW.kind,
                'jwks_uri', NEW.jwks_uri, 'audiences', to_jsonb(NEW.audiences),
                'claim_constraints', NEW.claim_constraints, 'enabled', NEW.enabled,
                'source', NEW.source, 'source_ref', NEW.source_ref,
                'first_contact', NEW.first_contact,
                'first_contact_project_id', NEW.first_contact_project_id,
                'first_contact_owner_user_id', NEW.first_contact_owner_user_id,
                'first_contact_credential_policy_id', NEW.first_contact_credential_policy_id,
                'accepted_audience', NEW.accepted_audience);
        END IF;
    ELSE
        action := action || '_ISSUER_BINDING';
        ident := rec.identity_id::text;
        IF TG_OP <> 'INSERT' THEN
            old_doc := jsonb_build_object(
                'id', OLD.id, 'issuer_id', OLD.issuer_id, 'subject_key', OLD.subject_key,
                'identity_id', OLD.identity_id, 'enabled', OLD.enabled,
                'explicitly_disabled', OLD.explicitly_disabled);
        END IF;
        IF TG_OP <> 'DELETE' THEN
            new_doc := jsonb_build_object(
                'id', NEW.id, 'issuer_id', NEW.issuer_id, 'subject_key', NEW.subject_key,
                'identity_id', NEW.identity_id, 'enabled', NEW.enabled,
                'explicitly_disabled', NEW.explicitly_disabled);
        END IF;
    END IF;

    actor := NULLIF(current_setting('zeroid.audit_actor', true), '');
    IF actor IS NULL THEN
        actor := COALESCE(rec.updated_by, '');
    END IF;

    INSERT INTO identity_audit_logs (
        account_id, project_id, caller_user_id, identity_id,
        table_name, action, status, old_data, new_data, created_at
    ) VALUES (
        rec.account_id, '', LEFT(actor, 255), ident,
        TG_TABLE_NAME, action, 'SUCCESS', old_doc, new_doc, current_timestamp
    );

    RETURN NULL;
END;
$BODY$;
